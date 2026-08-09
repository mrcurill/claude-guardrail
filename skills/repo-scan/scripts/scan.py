#!/usr/bin/env python3
"""Оркестратор сканирования репозитория на данные, запрещённые к передаче
внешним LLM. Вывод — по открытому стандарту SARIF 2.1.0 (OASIS).

Слои детекции (каждый — best-available с деградацией):
  1. Секреты/ключи/токены + git-история:
        Gitleaks (если найден бинарник), иначе встроенные regex из baseline.json.
  2. RU-документы (ИНН/СНИЛС/ОГРН/ОГРНИП/паспорт/карта/счёт):
        всегда встроенный слой с ПРОВЕРКОЙ КОНТРОЛЬНОЙ СУММЫ (ru_validators) —
        точнее, чем shape-правила Gitleaks. Опционально Presidio (NER: имена).
  3. Файловые паттерны (сертификаты, датасеты, keystore): всегда.
  4. Git-метаданные (авторы коммитов, сообщения): всегда, чистый git CLI.

Работает офлайн. Gitleaks и Presidio опциональны: при их отсутствии сканер
деградирует до встроенных regex/checksum и явно помечает это в SARIF и в
человекочитаемой сводке.

Значения находок маскируются — полные секреты не пишутся ни в SARIF, ни в сводку.

Коды возврата: 0 — чисто, 1 — есть review, 2 — есть error(block), 3 — конфиг не найден.
"""
import argparse
import fnmatch
import json
import math
import os
import re
import shutil
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ru_validators  # noqa: E402

TOOL_VERSION = "2.0.0"
TOOL_URI = "https://github.com/gitleaks/gitleaks"  # ядро секрет-слоя

EXCLUDED_DIRS = {
    ".git", "node_modules", "vendor", "dist", "build", "target",
    ".venv", "venv", "__pycache__", ".idea", ".vscode", "scan-results",
}
MAX_FILE_BYTES = 5 * 1024 * 1024
MAX_LINE_LEN = 2000
SEVERITY_LEVEL = {"block": "error", "review": "warning"}


# ---------------------------------------------------------------- утилиты

def mask(value):
    v = str(value).strip()
    if len(v) <= 8:
        return v[:2] + "…"
    return "{}…{} ({} симв.)".format(v[:4], v[-2:], len(v))


def is_binary(path):
    try:
        with open(path, "rb") as f:
            return b"\0" in f.read(8192)
    except OSError:
        return True


def git(args, root):
    try:
        out = subprocess.run(["git", "-C", root] + args, capture_output=True,
                             text=True, errors="replace", check=True)
        return out.stdout
    except (subprocess.CalledProcessError, FileNotFoundError):
        return None


# ---------------------------------------------------------------- находки

class Findings:
    def __init__(self):
        self.items = []
        self._seen = set()

    def add(self, rule, category, severity, uri, line, value, description,
            source, commit=None):
        masked = mask(value)
        key = (rule, uri, line, masked, commit or "")
        if key in self._seen:
            return
        self._seen.add(key)
        self.items.append({
            "rule": rule, "category": category, "severity": severity,
            "uri": uri, "line": line, "masked": masked,
            "description": description, "source": source, "commit": commit,
        })


# ---------------------------------------------------------------- baseline (fallback)

def load_rules(rules_dir):
    """Загружает baseline.json + опциональный internal.json.
    Возвращает (patterns, file_patterns, has_internal)."""
    patterns, file_patterns, has_internal = [], [], False
    for name in ("baseline.json", "internal.json"):
        path = os.path.join(rules_dir, name)
        if not os.path.exists(path):
            continue
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        contributed = False
        for p in data.get("patterns", []):
            if p.get("_example"):
                continue
            p["_re"] = re.compile(p["regex"])
            patterns.append(p)
            contributed = True
        for fp in data.get("file_patterns", []):
            if fp.get("_example"):
                continue
            file_patterns.append(fp)
            contributed = True
        if name == "internal.json" and contributed:
            has_internal = True
    return patterns, file_patterns, has_internal


def scan_text_line(line, uri, lineno, commit, findings, baseline_patterns,
                   apply_baseline, apply_ru):
    if len(line) > MAX_LINE_LEN:
        return
    if apply_baseline:
        for p in baseline_patterns:
            for m in p["_re"].finditer(line):
                findings.add(p["id"], p["category"], p["severity"], uri, lineno,
                             m.group(0), p.get("description", ""),
                             "builtin", commit)
    if apply_ru:
        for rid, cat, sev, value, desc in ru_validators.scan_line(line):
            findings.add(rid, cat, sev, uri, lineno, value, desc,
                         "builtin-checksum", commit)


def scan_worktree(root, findings, baseline_patterns, file_patterns,
                  apply_baseline, apply_ru):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in EXCLUDED_DIRS]
        for name in filenames:
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root)
            base = os.path.basename(rel)
            for fp in file_patterns:
                if fnmatch.fnmatch(base, fp["glob"]) or fnmatch.fnmatch(rel, fp["glob"]):
                    findings.add(fp["id"], fp["category"], fp["severity"], rel, 0,
                                 base, fp.get("description", ""), "builtin-file")
            try:
                if os.path.getsize(full) > MAX_FILE_BYTES or is_binary(full):
                    continue
            except OSError:
                continue
            try:
                with open(full, encoding="utf-8", errors="replace") as f:
                    for lineno, line in enumerate(f, 1):
                        scan_text_line(line.rstrip("\n"), rel, lineno, None,
                                       findings, baseline_patterns,
                                       apply_baseline, apply_ru)
            except OSError:
                continue


def scan_git_metadata(root, findings, baseline_patterns, apply_baseline, apply_ru):
    """Авторы коммитов (ПДн) + сканирование сообщений и добавленных строк диффов."""
    meta = git(["log", "--all", "--format=%h%x00%ae%x00%an%x00%s"], root)
    if meta is None:
        return False
    authors = {}
    for line in meta.splitlines():
        parts = line.split("\x00")
        if len(parts) != 4:
            continue
        sha, email, name, subject = parts
        authors.setdefault(email, name)
        scan_text_line(subject, "COMMIT_MESSAGE", 0, sha, findings,
                       baseline_patterns, apply_baseline, apply_ru)
    for email, name in sorted(authors.items()):
        findings.add("git-author", "pii", "review", "GIT_METADATA", 0,
                     "{} <{}>".format(name, email),
                     "Автор коммитов — ПДн сотрудника в git-метаданных",
                     "builtin-git")
    return True


def scan_git_history_content(root, findings, baseline_patterns, apply_baseline, apply_ru):
    diff = git(["log", "--all", "-p", "--unified=0", "--format=%x01%h"], root)
    if diff is None:
        return
    sha, cur_file = "?", "?"
    for line in diff.splitlines():
        if line.startswith("\x01"):
            sha = line[1:]
        elif line.startswith("+++ b/"):
            cur_file = line[6:]
        elif line.startswith("+") and not line.startswith("+++"):
            scan_text_line(line[1:], cur_file, 0, sha, findings,
                           baseline_patterns, apply_baseline, apply_ru)


# ---------------------------------------------------------------- Gitleaks

# Правила, которым Gitleaks не может проверить контрольную сумму → отдаём на разбор.
GITLEAKS_REVIEW_RULES = {
    "ru-inn", "ru-snils", "ru-snils-ctx", "ru-ogrn", "ru-passport",
    "ru-bank-account", "internal-hostname",
}


def find_gitleaks(explicit):
    if explicit:
        return explicit if os.path.exists(explicit) else None
    return shutil.which("gitleaks")


def run_gitleaks(binary, root, config, out_dir, scan_history):
    """Возвращает список сырых SARIF-results или None, если запуск не удался."""
    results = []
    # Новые версии: `gitleaks git` / `gitleaks dir`. Классические: `gitleaks detect`.
    variants = []
    if scan_history:
        variants.append(["git", root])
        variants.append(["detect", "--source", root])  # fallback для старых версий
    variants.append(["dir", root])
    variants.append(["detect", "--source", root, "--no-git"])

    tried_history = False
    tried_files = False
    for i, base in enumerate(variants):
        is_history = base[0] in ("git", "detect") and "--no-git" not in base
        if is_history and tried_history:
            continue
        if (not is_history) and tried_files:
            continue
        report = os.path.join(out_dir, "gitleaks-{}.sarif".format(i))
        cmd = [binary] + base + ["--config", config, "--report-format", "sarif",
                                 "--report-path", report, "--no-banner", "--exit-code", "0"]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, errors="replace")
        except (OSError, FileNotFoundError):
            return None
        if proc.returncode not in (0, 1) or not os.path.exists(report):
            continue  # неизвестная подкоманда/флаг в этой версии — пробуем следующий вариант
        try:
            with open(report, encoding="utf-8") as f:
                sarif = json.load(f)
        except (OSError, ValueError):
            continue
        for run in sarif.get("runs", []):
            results.extend(run.get("results", []))
        if is_history:
            tried_history = True
        else:
            tried_files = True
    if not tried_history and not tried_files:
        return None
    return results


def ingest_gitleaks(results, findings):
    for r in results:
        rule = r.get("ruleId", "gitleaks")
        sev = "review" if rule in GITLEAKS_REVIEW_RULES else "block"
        cat = "pii" if rule.startswith("ru-") else (
            "network" if rule == "internal-hostname" else "secrets")
        msg = r.get("message", {}).get("text", rule)
        for loc in r.get("locations", [{}]):
            phys = loc.get("physicalLocation", {})
            uri = phys.get("artifactLocation", {}).get("uri", "?")
            line = phys.get("region", {}).get("startLine", 0)
            snippet = phys.get("region", {}).get("snippet", {}).get("text", rule)
            commit = None
            for k, v in (r.get("partialFingerprints") or {}).items():
                if "commit" in k.lower():
                    commit = v
            findings.add(rule, cat, sev, uri, line, snippet, msg, "gitleaks", commit)


# ---------------------------------------------------------------- Presidio (опционально, NER)

def run_presidio_ner(root):
    """Опциональный слой: имена/локации через NER. Возвращает (findings_list, used)."""
    try:
        from presidio_analyzer import AnalyzerEngine
    except ImportError:
        return [], False
    try:
        analyzer = AnalyzerEngine(default_score_threshold=0.6)
    except Exception:
        return [], False
    out = []
    entities = ["PERSON", "LOCATION"]
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in EXCLUDED_DIRS]
        for name in filenames:
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root)
            try:
                if os.path.getsize(full) > MAX_FILE_BYTES or is_binary(full):
                    continue
                with open(full, encoding="utf-8", errors="replace") as f:
                    lines = f.readlines()
            except OSError:
                continue
            for lineno, line in enumerate(lines, 1):
                if len(line) > MAX_LINE_LEN:
                    continue
                try:
                    res = analyzer.analyze(text=line, language="ru", entities=entities)
                except Exception:
                    continue
                for e in res:
                    out.append((e.entity_type, rel, lineno, line[e.start:e.end]))
    return out, True


# ---------------------------------------------------------------- SARIF

def build_sarif(findings, meta):
    rules_index, sarif_rules = {}, []
    for f in findings.items:
        rid = f["rule"]
        if rid not in rules_index:
            rules_index[rid] = len(sarif_rules)
            sarif_rules.append({
                "id": rid,
                "shortDescription": {"text": f["description"] or rid},
                "properties": {"category": f["category"]},
                "defaultConfiguration": {"level": SEVERITY_LEVEL.get(f["severity"], "warning")},
            })
    results = []
    for f in findings.items:
        props = {"category": f["category"], "source": f["source"], "masked": f["masked"]}
        if f["commit"]:
            props["commit"] = f["commit"]
        region = {}
        if f["line"]:
            region["startLine"] = f["line"]
        phys = {"artifactLocation": {"uri": f["uri"]}}
        if region:
            phys["region"] = region
        results.append({
            "ruleId": f["rule"],
            "ruleIndex": rules_index[f["rule"]],
            "level": SEVERITY_LEVEL.get(f["severity"], "warning"),
            "message": {"text": "{} [{}] значение: {}".format(
                f["description"] or f["rule"], f["source"], f["masked"])},
            "locations": [{"physicalLocation": phys}],
            "partialFingerprints": {
                "primary": "{}:{}:{}:{}".format(f["rule"], f["uri"], f["line"], f["masked"]),
            },
            "properties": props,
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "repo-scan",
                "version": TOOL_VERSION,
                "informationUri": TOOL_URI,
                "rules": sarif_rules,
            }},
            "properties": meta,
            "results": results,
        }],
    }


def write_summary(out_dir, findings, meta):
    order = {"block": 0, "review": 1}
    items = sorted(findings.items,
                   key=lambda f: (order.get(f["severity"], 2), f["category"], f["uri"]))
    blocks = [f for f in items if f["severity"] == "block"]
    reviews = [f for f in items if f["severity"] == "review"]
    if blocks:
        verdict = "НЕ БЕЗОПАСЕН — блокирующие находки"
    elif reviews:
        verdict = "ТРЕБУЕТ РАЗБОРА — находки на ручную/LLM-оценку"
    else:
        verdict = "OK — автоматический слой находок не дал"

    L = ["# Сводка сканирования репозитория", "",
         "- Репозиторий: `{}`".format(meta["root"]),
         "- Слой секретов: **{}**".format(meta["secrets_layer"]),
         "- Слой RU-PII: **{}**".format(meta["pii_layer"]),
         "- NER (имена) через Presidio: **{}**".format(
             "да" if meta["presidio_used"] else "нет (имена/локации без NER не покрыты)"),
         "- Git-история: **{}**".format(
             "просканирована" if meta["history_scanned"] else "НЕ просканирована"),
         "- Полный машиночитаемый отчёт: `report.sarif` (SARIF 2.1.0)",
         "", "## Вердикт: {}".format(verdict), "",
         "Блокирующих (error): {}, на разбор (warning): {}".format(len(blocks), len(reviews)), ""]
    if not meta["internal_rules"]:
        L += ["> ⚠️ Правила из внутренних регламентов (internal.json) не подключены —",
              "> предварительный прогон, не финальный ОК.", ""]
    for title, arr in (("Блокирующие (error)", blocks), ("На разбор (warning)", reviews)):
        L += ["## {} ({})".format(title, len(arr)), ""]
        if not arr:
            L += ["Нет.", ""]
            continue
        L += ["| Правило | Кат. | Слой | Где | Значение (маска) |",
              "|---|---|---|---|---|"]
        for f in arr:
            loc = f["uri"] if not f["commit"] else "{} @ {}".format(f["uri"], f["commit"])
            if f["line"]:
                loc += ":{}".format(f["line"])
            L.append("| {} | {} | {} | `{}` | `{}` |".format(
                f["rule"], f["category"], f["source"], loc, f["masked"]))
        L.append("")
    with open(os.path.join(out_dir, "summary.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(L))
    return verdict, len(blocks), len(reviews)


# ---------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("root", help="путь к репозиторию")
    ap.add_argument("--rules", default=None, help="директория правил (по умолчанию ../rules)")
    ap.add_argument("--out", default=None, help="куда писать отчёт (по умолчанию <root>/scan-results)")
    ap.add_argument("--gitleaks-bin", default=None, help="путь к бинарнику gitleaks")
    ap.add_argument("--no-history", action="store_true", help="не сканировать git-историю")
    ap.add_argument("--no-presidio", action="store_true", help="не пытаться запускать Presidio")
    args = ap.parse_args()

    here = os.path.dirname(os.path.abspath(__file__))
    rules_dir = args.rules or os.path.join(here, "..", "rules")
    out_dir = args.out or os.path.join(args.root, "scan-results")
    os.makedirs(out_dir, exist_ok=True)

    baseline_patterns, file_patterns, internal_rules = load_rules(rules_dir)
    gitleaks_config = os.path.join(rules_dir, "gitleaks.toml")

    findings = Findings()

    # --- Слой 1: секреты + история ---
    gl_bin = find_gitleaks(args.gitleaks_bin)
    gl_results = None
    if gl_bin and os.path.exists(gitleaks_config):
        gl_results = run_gitleaks(gl_bin, args.root, gitleaks_config, out_dir,
                                  scan_history=not args.no_history)
    if gl_results is not None:
        ingest_gitleaks(gl_results, findings)
        secrets_layer = "gitleaks ({})".format(gl_bin)
        apply_baseline = False
    else:
        if not baseline_patterns:
            print("ОШИБКА: gitleaks недоступен и baseline.json не найден в {}".format(rules_dir),
                  file=sys.stderr)
            return 3
        secrets_layer = "встроенный fallback (baseline.json)"
        apply_baseline = True

    # --- Слой 3: файловые паттерны + слой 2 (RU checksum) по рабочему дереву ---
    scan_worktree(args.root, findings, baseline_patterns, file_patterns,
                  apply_baseline=apply_baseline, apply_ru=True)

    # --- Слой 4: git-метаданные + история (если не покрыта gitleaks или fallback) ---
    history_scanned = False
    if not args.no_history:
        history_scanned = scan_git_metadata(args.root, findings, baseline_patterns,
                                            apply_baseline, apply_ru=True)
        # содержимое истории: gitleaks уже сделал это для секретов; RU-checksum по истории
        # прогоняем всегда (gitleaks RU-правила без контрольной суммы). baseline — только
        # если gitleaks не было.
        if history_scanned:
            scan_git_history_content(args.root, findings, baseline_patterns,
                                     apply_baseline=apply_baseline, apply_ru=True)

    # --- Слой 2b: Presidio NER (опционально) ---
    presidio_used = False
    if not args.no_presidio:
        ner, presidio_used = run_presidio_ner(args.root)
        for entity, uri, line, value in ner:
            findings.add("presidio-" + entity.lower(), "pii", "review", uri, line,
                         value, "PII через NER Presidio: " + entity, "presidio")

    meta = {
        "root": os.path.abspath(args.root),
        "tool_version": TOOL_VERSION,
        "secrets_layer": secrets_layer,
        "pii_layer": "checksum (ru_validators)" + (" + Presidio NER" if presidio_used else ""),
        "presidio_used": presidio_used,
        "history_scanned": history_scanned,
        "internal_rules": internal_rules,
        "excluded_dirs": sorted(EXCLUDED_DIRS),
    }

    sarif = build_sarif(findings, meta)
    with open(os.path.join(out_dir, "report.sarif"), "w", encoding="utf-8") as f:
        json.dump(sarif, f, ensure_ascii=False, indent=2)
    verdict, n_block, n_review = write_summary(out_dir, findings, meta)

    print("Слой секретов: {}".format(secrets_layer))
    print("Слой RU-PII:   {}".format(meta["pii_layer"]))
    print("Вердикт: {}".format(verdict))
    print("SARIF:   {}".format(os.path.join(out_dir, "report.sarif")))
    print("Сводка:  {}".format(os.path.join(out_dir, "summary.md")))
    return 2 if n_block else (1 if n_review else 0)


if __name__ == "__main__":
    sys.exit(main())
