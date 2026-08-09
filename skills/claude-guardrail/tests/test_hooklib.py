import io, json, os, sys, importlib

def _fresh(monkeypatch, tmp_path):
    monkeypatch.setenv("GUARDRAIL_HOME", str(tmp_path))
    import hooklib
    importlib.reload(hooklib)
    return hooklib

def test_read_event_parses_stdin(monkeypatch, tmp_path):
    hooklib = _fresh(monkeypatch, tmp_path)
    monkeypatch.setattr("sys.stdin", io.StringIO('{"a":1}'))
    assert hooklib.read_event() == {"a": 1}

def test_read_event_returns_empty_on_bad_json(monkeypatch, tmp_path):
    hooklib = _fresh(monkeypatch, tmp_path)
    monkeypatch.setattr("sys.stdin", io.StringIO('not json'))
    assert hooklib.read_event() == {}

def test_audit_writes_masked_only(monkeypatch, tmp_path):
    hooklib = _fresh(monkeypatch, tmp_path)
    findings = [{"rule": "ru-inn", "category": "pii", "severity": "block",
                 "masked": "7830…93", "value": "7830002293"}]
    hooklib.audit("PostToolUse", "Bash", "redacted", findings, session="s1")
    logtext = open(hooklib.AUDIT_PATH, encoding="utf-8").read()
    assert "7830002293" not in logtext          # полное значение НЕ попадает
    assert "7830…93" in logtext
    rec = json.loads(logtext.splitlines()[-1])
    assert rec["action"] == "redacted" and rec["rules"] == ["ru-inn"]

def test_emit_block_prints_decision(monkeypatch, tmp_path, capsys):
    hooklib = _fresh(monkeypatch, tmp_path)
    with_exit = None
    try:
        hooklib.emit_block("nope")
    except SystemExit as e:
        with_exit = e.code
    out = json.loads(capsys.readouterr().out)
    assert out["decision"] == "block" and out["reason"] == "nope"
    assert with_exit == 0

def test_run_hook_fails_closed_on_exception(monkeypatch, tmp_path, capsys):
    hooklib = _fresh(monkeypatch, tmp_path)
    def boom(event):
        raise ValueError("x")
    try:
        hooklib.run_hook(boom)
    except SystemExit:
        pass
    out = json.loads(capsys.readouterr().out)
    assert out["decision"] == "block"           # fail-closed
