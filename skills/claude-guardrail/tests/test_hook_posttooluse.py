import json, os, subprocess, sys

BUNDLE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bundle")
HOOK = os.path.join(BUNDLE, "hook_posttooluse.py")

def _run(event, home):
    env = dict(os.environ, GUARDRAIL_HOME=home)
    return subprocess.run([sys.executable, HOOK], input=json.dumps(event),
                          capture_output=True, text=True, env=env)

def test_bash_output_with_email_is_redacted(tmp_path):
    ev = {"tool_name": "Bash", "tool_response": "user ivan@client-mail.ru logged in",
          "session_id": "s"}
    out = json.loads(_run(ev, str(tmp_path)).stdout)
    upd = out["hookSpecificOutput"]["updatedToolOutput"]
    assert "ivan@client-mail.ru" not in upd
    assert "[REDACTED:pii]" in upd

def test_bash_output_with_private_key_is_blocked(tmp_path):
    ev = {"tool_name": "Bash",
          "tool_response": "-----BEGIN RSA PRIVATE KEY-----", "session_id": "s"}
    out = json.loads(_run(ev, str(tmp_path)).stdout)
    assert out["decision"] == "block"          # block-severity не маскируем

def test_read_with_pii_is_blocked_not_redacted(tmp_path):
    ev = {"tool_name": "Read", "tool_response": "email = ivan@client-mail.ru",
          "session_id": "s"}
    out = json.loads(_run(ev, str(tmp_path)).stdout)
    assert out["decision"] == "block"
    assert "updatedToolOutput" not in out.get("hookSpecificOutput", {})

def test_clean_bash_output_passes(tmp_path):
    ev = {"tool_name": "Bash", "tool_response": "build ok", "session_id": "s"}
    assert _run(ev, str(tmp_path)).stdout.strip() == ""

def test_dict_tool_response_stdout_is_handled(tmp_path):
    ev = {"tool_name": "Bash", "tool_response": {"stdout": "AKIAIOSFODNN7EXAMPLE", "stderr": ""},
          "session_id": "s"}
    out = json.loads(_run(ev, str(tmp_path)).stdout)
    assert out["decision"] == "block"

def test_read_with_nested_file_content_is_blocked(tmp_path):
    """Real Claude Code Read responses commonly nest content under a `file`
    object — _extract_output must dig into it instead of failing open."""
    ev = {"tool_name": "Read",
          "tool_response": {"file": {"content": "email = ivan@client-mail.ru"}},
          "session_id": "s"}
    out = json.loads(_run(ev, str(tmp_path)).stdout)
    assert out["decision"] == "block"

def test_unparseable_dict_response_fails_closed(tmp_path):
    """A present-but-unrecognized payload shape must block rather than pass
    silently (fail-closed), even though no known text field was found."""
    ev = {"tool_name": "Bash",
          "tool_response": {"weird": {"nested": {"deep": "x"}}},
          "session_id": "s"}
    res = _run(ev, str(tmp_path))
    out = json.loads(res.stdout)
    assert out["decision"] == "block"
    assert "fail-closed" in out["reason"] or "заблокировано" in out["reason"]
    audit_path = os.path.join(str(tmp_path), "audit.jsonl")
    with open(audit_path, encoding="utf-8") as f:
        recs = [json.loads(line) for line in f]
    assert any(r["action"] == "blocked-unparsed" for r in recs)

def test_empty_tool_response_passes_silently(tmp_path):
    ev = {"tool_name": "Bash", "tool_response": "", "session_id": "s"}
    res = _run(ev, str(tmp_path))
    assert res.returncode == 0
    assert res.stdout.strip() == ""

def test_missing_tool_response_passes_silently(tmp_path):
    ev = {"tool_name": "Bash", "session_id": "s"}
    res = _run(ev, str(tmp_path))
    assert res.returncode == 0
    assert res.stdout.strip() == ""

def test_oversize_output_is_blocked_fail_closed(tmp_path, monkeypatch):
    """Output larger than detect.MAX_BYTES must be blocked outright rather
    than redacted on the untruncated full text (which would leak a secret
    located past the truncation point)."""
    env = dict(os.environ, GUARDRAIL_HOME=str(tmp_path), GUARDRAIL_TEST_MAX_BYTES="1000")
    # Patch MAX_BYTES via a small wrapper script that imports the hook module,
    # monkeypatches detect.MAX_BYTES to a small value, then calls main().
    driver = os.path.join(str(tmp_path), "driver.py")
    with open(driver, "w", encoding="utf-8") as f:
        f.write(
            "import sys, json\n"
            "sys.path.insert(0, {bundle!r})\n"
            "import detect, hook_posttooluse, hooklib\n"
            "detect.MAX_BYTES = 1000\n"
            "hooklib.run_hook(hook_posttooluse.main)\n".format(bundle=BUNDLE)
        )
    big_output = "x" * 2000
    ev = {"tool_name": "Bash", "tool_response": big_output, "session_id": "s"}
    res = subprocess.run([sys.executable, driver], input=json.dumps(ev),
                          capture_output=True, text=True, env=env)
    out = json.loads(res.stdout)
    assert out["decision"] == "block"
    assert "лимит" in out["reason"] or "превышает" in out["reason"]
    audit_path = os.path.join(str(tmp_path), "audit.jsonl")
    with open(audit_path, encoding="utf-8") as f:
        recs = [json.loads(line) for line in f]
    assert any(r["action"] == "blocked-oversize" for r in recs)


# --- Регрессия на РЕАЛЬНЫЙ контракт хуков Claude Code (Task 1 spike, 2026-08-09) ---
# Формы payload'а сняты пробником на реальном CLI:
#   Read  → tool_response = {"type":"text","file":{"filePath":...,"content":"...", ...}}
#   Bash  → tool_response = {"stdout":"...","stderr":"","interrupted":false, ...}

def test_real_read_payload_shape_is_blocked(tmp_path):
    ev = {
        "tool_name": "Read",
        "tool_response": {
            "type": "text",
            "file": {
                "filePath": "/Users/x/probe_sample.txt",
                "content": "api_key = AKIAIOSFODNN7EXAMPLE\n",
                "numLines": 2, "startLine": 1, "totalLines": 2,
            },
        },
        "session_id": "s",
    }
    out = json.loads(_run(ev, str(tmp_path)).stdout)
    assert out["decision"] == "block"                      # Read всегда блок при находке
    assert "AKIAIOSFODNN7EXAMPLE" not in _run(ev, str(tmp_path)).stdout  # только маска

def test_real_bash_payload_shape_is_redacted(tmp_path):
    ev = {
        "tool_name": "Bash",
        "tool_response": {
            "stdout": "user ivan@client-mail.ru logged in",
            "stderr": "", "interrupted": False, "isImage": False,
            "noOutputExpected": False,
        },
        "session_id": "s",
    }
    out = json.loads(_run(ev, str(tmp_path)).stdout)
    upd = out["hookSpecificOutput"]["updatedToolOutput"]
    assert "ivan@client-mail.ru" not in upd
    assert "[REDACTED:pii]" in upd

def test_real_clean_bash_payload_passes_silently(tmp_path):
    ev = {
        "tool_name": "Bash",
        "tool_response": {
            "stdout": "привет-проба", "stderr": "", "interrupted": False,
            "isImage": False, "noOutputExpected": False,
        },
        "session_id": "s",
    }
    assert _run(ev, str(tmp_path)).stdout.strip() == ""    # чистый вывод — тихий пропуск
