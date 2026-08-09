import json, os, subprocess

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))     # skills/claude-guardrail
INSTALL = os.path.join(ROOT, "install.sh")

def _install(home, *args):
    env = dict(os.environ, HOME=str(home))
    return subprocess.run(["bash", INSTALL, *args], capture_output=True, text=True, env=env)

def _settings(home):
    return json.load(open(os.path.join(home, ".claude", "settings.json"), encoding="utf-8"))

def _prep(home):
    os.makedirs(os.path.join(home, ".claude"), exist_ok=True)

def test_install_creates_bundle_and_hooks(tmp_path):
    _prep(tmp_path)
    # существующая пользовательская настройка должна сохраниться
    open(os.path.join(tmp_path, ".claude", "settings.json"), "w").write(
        json.dumps({"model": "opus", "hooks": {"Stop": [{"hooks": [{"command": "mine"}]}]}}))
    r = _install(tmp_path)
    assert r.returncode == 0, r.stderr
    assert os.path.exists(os.path.join(tmp_path, ".claude", "vnd-guardrail", "detect.py"))
    assert os.path.exists(os.path.join(tmp_path, ".claude", "vnd-guardrail", "ru_validators.py"))
    s = _settings(tmp_path)
    assert s["model"] == "opus"                         # чужое цело
    assert "Stop" in s["hooks"]                         # чужой хук цел
    assert "PostToolUse" in s["hooks"]                  # наши добавлены
    assert any("Read(.env)" in d for d in s["permissions"]["deny"])

def test_install_is_idempotent(tmp_path):
    _prep(tmp_path)
    _install(tmp_path); _install(tmp_path)
    s = _settings(tmp_path)
    # не задваиваем deny-правила
    assert s["permissions"]["deny"].count("Read(.env)") == 1

def test_install_makes_backup(tmp_path):
    _prep(tmp_path)
    open(os.path.join(tmp_path, ".claude", "settings.json"), "w").write("{}")
    _install(tmp_path)
    baks = [f for f in os.listdir(os.path.join(tmp_path, ".claude"))
            if f.startswith("settings.json.bak-")]
    assert baks

def test_uninstall_reverses(tmp_path):
    _prep(tmp_path)
    open(os.path.join(tmp_path, ".claude", "settings.json"), "w").write(
        json.dumps({"model": "opus"}))
    _install(tmp_path)
    _install(tmp_path, "--uninstall")
    s = _settings(tmp_path)
    assert s.get("model") == "opus"                     # чужое вернулось/цело
    assert "PostToolUse" not in s.get("hooks", {})      # наши сняты
    assert not os.path.exists(os.path.join(tmp_path, ".claude", "vnd-guardrail"))

def test_uninstall_preserves_user_preexisting_deny(tmp_path):
    _prep(tmp_path)
    # пользователь уже сам запретил Read(.env) до нашей установки
    open(os.path.join(tmp_path, ".claude", "settings.json"), "w").write(
        json.dumps({"permissions": {"deny": ["Read(.env)", "Read(**/mysecret.yaml)"]}}))
    _install(tmp_path)
    _install(tmp_path, "--uninstall")
    s = _settings(tmp_path)
    assert "Read(.env)" in s.get("permissions", {}).get("deny", [])
    assert "Read(**/mysecret.yaml)" in s.get("permissions", {}).get("deny", [])

def test_user_own_hook_of_same_type_survives(tmp_path):
    _prep(tmp_path)
    own_hook = {"matcher": "*", "hooks": [{"type": "command", "command": "my-own.py"}]}
    open(os.path.join(tmp_path, ".claude", "settings.json"), "w").write(
        json.dumps({"hooks": {"PreToolUse": [own_hook]}}))
    r = _install(tmp_path)
    assert r.returncode == 0, r.stderr
    s = _settings(tmp_path)
    pre = s["hooks"]["PreToolUse"]
    assert any(h.get("hooks", [{}])[0].get("command") == "my-own.py" for h in pre)
    assert any(h.get("_vnd_guardrail") for h in pre)

    _install(tmp_path, "--uninstall")
    s2 = _settings(tmp_path)
    pre2 = s2.get("hooks", {}).get("PreToolUse", [])
    assert any(h.get("hooks", [{}])[0].get("command") == "my-own.py" for h in pre2)
    assert not any(h.get("_vnd_guardrail") for h in pre2)


UNINSTALL = os.path.join(ROOT, "uninstall.sh")

def test_uninstall_script_reverses_without_flags(tmp_path):
    _prep(tmp_path)
    open(os.path.join(tmp_path, ".claude", "settings.json"), "w").write(
        json.dumps({"model": "opus"}))
    _install(tmp_path)                                   # поставить
    env = dict(os.environ, HOME=str(tmp_path))
    r = subprocess.run(["bash", UNINSTALL], capture_output=True, text=True, env=env)
    assert r.returncode == 0, r.stderr
    s = _settings(tmp_path)
    assert s.get("model") == "opus"                      # чужое цело
    assert "PostToolUse" not in s.get("hooks", {})       # наши хуки сняты
    assert not os.path.exists(os.path.join(tmp_path, ".claude", "vnd-guardrail"))
