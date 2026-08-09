#!/usr/bin/env python3
# skills/claude-guardrail/bundle/merge_settings.py
"""Идемпотентный merge хуков и permissions.deny в settings.json под маркером
_vnd_guardrail. Наши записи помечаются, чтобы повторный запуск обновлял их,
а --uninstall снимал, не трогая чужое.

Учёт добавленных deny-правил: при install() мы записываем в
<bundle>/added_deny.json только те правила из бандла, которых ДО нашего
изменения ещё не было в settings — т.е. по-настоящему наши. При --uninstall
удаляются только они; уже существовавшие (чужие) deny-правила не трогаются.
Если added_deny.json отсутствует (например устаревшая установка), при
uninstall deny-правила вообще не удаляются — это безопаснее, чем гадать по
статическому списку бандла."""
import json
import os
import sys
import tempfile

MARK = "_vnd_guardrail"
EVENTS = ["PreToolUse", "PostToolUse", "UserPromptSubmit"]
SCRIPT = {"PreToolUse": "hook_pretooluse.py",
          "PostToolUse": "hook_posttooluse.py",
          "UserPromptSubmit": "hook_userpromptsubmit.py"}
ADDED_DENY_FILE = "added_deny.json"


def _load(path):
    """(data, warning). warning не None, если файл существовал, но не
    распарсился как JSON (в отличие от отсутствующего файла — это норма)."""
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f), None
    except FileNotFoundError:
        return {}, None
    except (OSError, ValueError) as e:
        return {}, str(e)


def _atomic_write(path, obj):
    d = os.path.dirname(os.path.abspath(path)) or "."
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".vnd-guardrail-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(obj, f, ensure_ascii=False, indent=2)
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _warn_if_invalid(path, warn):
    if warn:
        sys.stderr.write(
            "предупреждение: {} не распарсился как JSON ({}) — будет "
            "заменён (старое содержимое сохранено в .bak)\n".format(path, warn))


def _our_entry(bundle, event):
    return {MARK: True, "hooks": [{"type": "command",
            "command": "python3 {}".format(os.path.join(bundle, SCRIPT[event]))}]}


def _strip_ours(lst):
    return [x for x in (lst or []) if not (isinstance(x, dict) and x.get(MARK))]


def _added_deny_path(bundle):
    return os.path.join(bundle, ADDED_DENY_FILE)


def install(path, bundle, deny_path):
    data, warn = _load(path)
    _warn_if_invalid(path, warn)

    hooks = data.setdefault("hooks", {})
    for ev in EVENTS:
        hooks[ev] = _strip_ours(hooks.get(ev)) + [_our_entry(bundle, ev)]

    deny_bundle = json.load(open(deny_path, encoding="utf-8"))
    perms = data.setdefault("permissions", {})
    cur = perms.setdefault("deny", [])

    added_path = _added_deny_path(bundle)
    try:
        prev_added = set(json.load(open(added_path, encoding="utf-8")))
    except (OSError, ValueError):
        prev_added = set()

    # Отслеживаем только правила, которые реально добавляем мы: если правило
    # уже было в deny (и мы его раньше не добавляли) — оно чужое, не трогаем.
    tracked = set()
    for rule in deny_bundle:
        if rule in cur:
            if rule in prev_added:
                tracked.add(rule)      # наше со времён прошлой установки
            # иначе уже было у пользователя — не считаем своим
        else:
            cur.append(rule)
            tracked.add(rule)          # добавили только что — наше

    _atomic_write(added_path, sorted(tracked))
    _atomic_write(path, data)


def uninstall(path, bundle):
    data, warn = _load(path)
    _warn_if_invalid(path, warn)

    hooks = data.get("hooks", {})
    for ev in EVENTS:
        cleaned = _strip_ours(hooks.get(ev))
        if cleaned:
            hooks[ev] = cleaned
        else:
            hooks.pop(ev, None)
    if not hooks:
        data.pop("hooks", None)

    added_path = _added_deny_path(bundle)
    try:
        to_remove = set(json.load(open(added_path, encoding="utf-8")))
    except (OSError, ValueError):
        to_remove = set()   # нет записи о наших правилах — ничего не удаляем

    perms = data.get("permissions", {})
    if "deny" in perms and to_remove:
        perms["deny"] = [r for r in perms["deny"] if r not in to_remove]
        if not perms["deny"]:
            perms.pop("deny")
    if not perms:
        data.pop("permissions", None)

    _atomic_write(path, data)
    try:
        os.remove(added_path)
    except OSError:
        pass


if __name__ == "__main__":
    args = sys.argv[1:]
    if "--uninstall" in args:
        args.remove("--uninstall")
        uninstall(args[0], args[1])
    else:
        install(args[0], args[1], args[2])
