import json, os, subprocess, sys

BUNDLE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bundle")
HOOK = os.path.join(BUNDLE, "hook_userpromptsubmit.py")

def _run(event, home):
    env = dict(os.environ, GUARDRAIL_HOME=home)
    p = subprocess.run([sys.executable, HOOK], input=json.dumps(event),
                       capture_output=True, text=True, env=env)
    return p

def test_blocks_prompt_with_secret(tmp_path):
    p = _run({"prompt": "вот ключ AKIAIOSFODNN7EXAMPLE помоги", "session_id": "s"},
             str(tmp_path))
    out = json.loads(p.stdout)
    assert out["decision"] == "block"
    assert "AKIAIOSFODNN7EXAMPLE" not in p.stdout          # только маска

def test_allows_clean_prompt(tmp_path):
    p = _run({"prompt": "почини мой цикл в main.py", "session_id": "s"}, str(tmp_path))
    assert p.stdout.strip() == ""                          # тихий пропуск

def test_blocks_valid_inn_prompt(tmp_path):
    p = _run({"prompt": "клиент инн 7830002293", "session_id": "s"}, str(tmp_path))
    assert json.loads(p.stdout)["decision"] == "block"
