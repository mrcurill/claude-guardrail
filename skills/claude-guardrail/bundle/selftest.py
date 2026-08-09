#!/usr/bin/env python3
"""Самопроверка барьера: (1) детекция ловит эталон и пропускает синтетику-негатив;
(2) при переданном settings_path — что хуки прописаны. Возвращает 0 при успехе."""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import detect

_MUST_CATCH = [
    ("valid-inn", "инн 7830002293", "ru-inn"),
    ("private-key", "-----BEGIN RSA PRIVATE KEY-----", "private-key-header"),
    ("aws", "AKIAIOSFODNN7EXAMPLE", "aws-access-key"),
]
_MUST_IGNORE = ["inn 7830002290", "просто обычный код x = 1"]


def _detection_ok():
    for _, text, rule in _MUST_CATCH:
        if not any(f["rule"] == rule for f in detect.scan_text(text)):
            return False, "не поймано: " + rule
    for text in _MUST_IGNORE:
        if detect.scan_text(text):
            return False, "ложное срабатывание: " + text
    return True, "детекция ок"


def _wiring_ok(settings_path):
    try:
        with open(settings_path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return False, "settings.json не читается"

    # Guard that data is a dict
    if not isinstance(data, dict):
        return False, "settings.json не является объектом"

    hooks = data.get("hooks", {})
    # Guard that hooks is a dict
    if not isinstance(hooks, dict):
        return False, "hooks должны быть объектом"

    # Check that all three events are wired with their respective guardrail scripts
    required_events = {
        "PreToolUse": "hook_pretooluse.py",
        "PostToolUse": "hook_posttooluse.py",
        "UserPromptSubmit": "hook_userpromptsubmit.py"
    }

    for event, expected_basename in required_events.items():
        hook_list = hooks.get(event, [])
        if not isinstance(hook_list, list):
            return False, f"{event}: хуки должны быть массивом"

        # Collect all command strings for this event
        commands = []
        for hook_entry in hook_list:
            if isinstance(hook_entry, dict) and "hooks" in hook_entry:
                hook_scripts = hook_entry["hooks"]
                if isinstance(hook_scripts, list):
                    for script in hook_scripts:
                        if isinstance(script, dict) and "command" in script:
                            commands.append(script["command"])

        # Check if expected basename appears in at least one command
        if not any(expected_basename in cmd for cmd in commands):
            return False, f"{event} не подключен к guardrail ({expected_basename})"

    return True, "проводка ок"


def run(settings_path=None):
    ok, msg = _detection_ok()
    if not ok:
        print("SELFTEST FAIL:", msg)
        return 1
    if settings_path is not None:
        ok, msg = _wiring_ok(settings_path)
        if not ok:
            print("SELFTEST FAIL:", msg)
            return 2
    print("SELFTEST OK")
    return 0


if __name__ == "__main__":
    sp = os.path.join(os.path.expanduser("~"), ".claude", "settings.json")
    sys.exit(run(settings_path=sp if os.path.exists(sp) else None))
