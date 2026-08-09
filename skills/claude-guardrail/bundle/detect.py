"""Ядро детекции чувствительных данных для runtime-барьера Claude Code.
Только stdlib. Переиспользует ru_validators + baseline.json из skills/repo-scan
(единый источник правды). scan_text работает по многострочному тексту и
возвращает находки с абсолютными смещениями для последующего вымарывания.
"""
import json
import os
import re
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))


def _locate():
    """Возвращает (dir_с_ru_validators, путь_к_baseline.json)."""
    if os.path.exists(os.path.join(_HERE, "ru_validators.py")):
        return _HERE, os.path.join(_HERE, "baseline.json")          # установленный плоский бандл
    repo = os.path.normpath(os.path.join(_HERE, "..", "..", "repo-scan"))
    return os.path.join(repo, "scripts"), os.path.join(repo, "rules", "baseline.json")


_RU_DIR, _BASELINE_PATH = _locate()
sys.path.insert(0, _RU_DIR)
import ru_validators  # noqa: E402


def _load_baseline():
    with open(_BASELINE_PATH, encoding="utf-8") as f:
        data = json.load(f)
    out = []
    for p in data.get("patterns", []):
        if p.get("_example"):
            continue
        out.append({"id": p["id"], "category": p["category"],
                    "severity": p["severity"], "_re": re.compile(p["regex"]),
                    "description": p.get("description", "")})
    return out


BASELINE_PATTERNS = _load_baseline()
MAX_BYTES = 5_000_000
# Защита от катастрофического backtracking на аномально длинных строках без
# переводов строк: такие строки не прогоняем через каталог регэкспов, а
# считаем находкой block-уровня (fail-closed), чтобы не потерять контроль
# времени выполнения хука.
MAX_LINE_BYTES = 20000


def mask(value):
    v = str(value).strip()
    if len(v) <= 2:
        return "…"
    if len(v) <= 8:
        return v[:2] + "…"
    return "{}…{} ({} симв.)".format(v[:4], v[-2:], len(v))


def _finding(rule, category, severity, start, end, value, description):
    return {"rule": rule, "category": category, "severity": severity,
            "start": start, "end": end, "value": value,
            "masked": mask(value), "description": description}


def scan_text(text, max_bytes=MAX_BYTES):
    if not text:
        return []
    if len(text.encode("utf-8")) > max_bytes:
        text = text.encode("utf-8")[:max_bytes].decode("utf-8", "ignore")
    findings = []
    offset = 0
    for line in text.splitlines(keepends=True):
        s = line.rstrip("\n")
        if len(s.encode("utf-8")) > MAX_LINE_BYTES:
            findings.append({
                "rule": "oversize-line", "category": "secrets", "severity": "block",
                "start": offset, "end": offset + len(s), "value": "",
                "masked": "<{} симв. строка не просканирована>".format(len(s)),
                "description": "Строка длиннее лимита — не просканирована, блокируется из осторожности",
            })
            offset += len(line)
            continue
        for ent in ru_validators.RU_ENTITIES:
            for m in re.finditer(ent["regex"], s):
                val = m.group(0)
                if ent["validate"] is not None:
                    if not ent["validate"](val):
                        continue
                elif not ru_validators.context_ok(ent, s):
                    continue
                findings.append(_finding(ent["id"], ent["category"], ent["severity"],
                                         offset + m.start(), offset + m.end(), val,
                                         ent["description"]))
        for p in BASELINE_PATTERNS:
            for m in p["_re"].finditer(s):
                findings.append(_finding(p["id"], p["category"], p["severity"],
                                         offset + m.start(), offset + m.end(),
                                         m.group(0), p["description"]))
        offset += len(line)
    return findings


def redact(text, findings):
    """Заменяет спаны находок на [REDACTED:<category>], справа налево.
    Перекрывающиеся и смежные спаны объединяются в один редакт."""
    if not findings:
        return text
    # Sort by start position, then by end position (descending) for stable ordering
    ordered = sorted(findings, key=lambda f: (f["start"], -f["end"]))
    # Merge overlapping/adjacent intervals
    merged = []
    for f in ordered:
        if merged and f["start"] <= merged[-1]["end"]:
            # Overlapping: extend the last merged interval
            merged[-1]["end"] = max(merged[-1]["end"], f["end"])
            # Keep category from first finding in the merge
        else:
            # Non-overlapping: start a new merged interval
            merged.append({"start": f["start"], "end": f["end"], "category": f["category"]})
    # Redact merged intervals from right to left
    for interval in sorted(merged, key=lambda i: i["start"], reverse=True):
        text = text[:interval["start"]] + "[REDACTED:%s]" % interval["category"] + text[interval["end"]:]
    return text


def has_block(findings):
    return any(f["severity"] == "block" for f in findings)
