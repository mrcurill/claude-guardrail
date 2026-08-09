"""Общая обвязка хуков: чтение события, аудит-лог, fail-closed, эмиттеры решений.
Только stdlib. В лог пишутся только маскированные значения.
"""
import json
import os
import sys
import datetime

_HERE = os.path.dirname(os.path.abspath(__file__))
HOME = os.environ.get("GUARDRAIL_HOME") or os.path.join(
    os.path.expanduser("~"), ".claude", "vnd-guardrail")
AUDIT_PATH = os.path.join(HOME, "audit.jsonl")
_MAX_AUDIT = 10 * 1024 * 1024


def read_event():
    try:
        return json.loads(sys.stdin.read() or "{}")
    except (ValueError, OSError):
        return {}


def ruleset_version():
    path = os.path.join(_HERE, "VERSION")
    try:
        return open(path, encoding="utf-8").read().strip() or "dev"
    except OSError:
        return "dev"


def _rotate():
    try:
        if os.path.exists(AUDIT_PATH) and os.path.getsize(AUDIT_PATH) > _MAX_AUDIT:
            os.replace(AUDIT_PATH, AUDIT_PATH + ".1")
    except OSError:
        pass


def audit(event, tool, action, findings, session=""):
    os.makedirs(HOME, exist_ok=True)
    _rotate()
    rec = {
        "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "event": event, "tool": tool, "action": action,
        "rules": sorted({f["rule"] for f in findings}),
        "masked": [f["masked"] for f in findings],
        "ruleset": ruleset_version(), "session": session,
    }
    try:
        with open(AUDIT_PATH, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    except OSError:
        pass


def _print(obj):
    sys.stdout.write(json.dumps(obj, ensure_ascii=False))
    sys.exit(0)


def emit_pretool_deny(reason):
    _print({"hookSpecificOutput": {"hookEventName": "PreToolUse",
                                   "permissionDecision": "deny",
                                   "permissionDecisionReason": reason}})


def emit_posttool_redact(updated_output):
    _print({"hookSpecificOutput": {"hookEventName": "PostToolUse",
                                   "updatedToolOutput": updated_output}})


def emit_block(reason):
    _print({"decision": "block", "reason": reason})


def run_hook(main):
    """Вызывает main(event). При любой ошибке — fail-closed (block) + лог."""
    event = read_event()
    try:
        main(event)
    except SystemExit:
        raise
    except Exception as e:  # noqa: BLE001 — намеренно ловим всё для fail-closed
        try:
            audit(event.get("hook_event_name", "?"), event.get("tool_name", "?"),
                  "error", [], session=event.get("session_id", ""))
        except Exception:
            pass
        emit_block("Барьер утечек: внутренняя ошибка хука ({}). "
                   "Действие заблокировано (fail-closed).".format(type(e).__name__))
