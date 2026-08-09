import json, os, sys
BUNDLE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bundle")
sys.path.insert(0, BUNDLE)
import selftest

def test_detection_selfcheck_passes():
    assert selftest.run(settings_path=None) == 0     # детекция эталона работает

def test_wiring_check_fails_without_hooks(tmp_path):
    sp = tmp_path / "settings.json"
    sp.write_text("{}", encoding="utf-8")
    assert selftest.run(settings_path=str(sp)) != 0   # хуки не прописаны

def test_wiring_check_passes_with_hooks(tmp_path):
    sp = tmp_path / "settings.json"
    sp.write_text(json.dumps({"hooks": {
        "PreToolUse": [{"hooks": [{"command": "python3 x/hook_pretooluse.py"}]}],
        "PostToolUse": [{"hooks": [{"command": "python3 x/hook_posttooluse.py"}]}],
        "UserPromptSubmit": [{"hooks": [{"command": "python3 x/hook_userpromptsubmit.py"}]}]
    }}), encoding="utf-8")
    # детекция + все три события правильно проводены
    assert selftest.run(settings_path=str(sp)) == 0

def test_wiring_fails_when_hook_is_unrelated(tmp_path):
    sp = tmp_path / "settings.json"
    sp.write_text(json.dumps({"hooks": {
        "PreToolUse": [{"hooks": [{"command": "python3 other.py"}]}],
        "PostToolUse": [{"hooks": [{"command": "python3 other.py"}]}],
        "UserPromptSubmit": [{"hooks": [{"command": "python3 other.py"}]}]
    }}), encoding="utf-8")
    # хуки есть, но команды не ссылаются на guardrail скрипты
    assert selftest.run(settings_path=str(sp)) != 0

def test_wiring_fails_on_partial_wiring(tmp_path):
    sp = tmp_path / "settings.json"
    sp.write_text(json.dumps({"hooks": {
        "UserPromptSubmit": [{"hooks": [{"command": "python3 x/hook_userpromptsubmit.py"}]}]
    }}), encoding="utf-8")
    # только одно событие проводено, два других отсутствуют
    assert selftest.run(settings_path=str(sp)) != 0
