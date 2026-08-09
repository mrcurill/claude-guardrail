import time
import detect

def test_scan_text_finds_valid_inn_with_span():
    text = "client_inn = 7830002293\n"
    fs = detect.scan_text(text)
    inn = [f for f in fs if f["rule"] == "ru-inn"]
    assert len(inn) == 1
    assert text[inn[0]["start"]:inn[0]["end"]] == "7830002293"
    assert inn[0]["severity"] == "block"

def test_scan_text_ignores_bad_checksum_inn():
    fs = detect.scan_text("inn = 7830002290\n")   # битая контрольная сумма
    assert not any(f["rule"] == "ru-inn" for f in fs)

def test_scan_text_finds_private_key_from_baseline():
    fs = detect.scan_text("-----BEGIN RSA PRIVATE KEY-----\n")
    assert any(f["rule"] == "private-key-header" and f["severity"] == "block" for f in fs)

def test_scan_text_spans_are_absolute_across_lines():
    text = "line one\nтокен AKIAIOSFODNN7EXAMPLE\n"
    fs = detect.scan_text(text)
    aws = [f for f in fs if f["rule"] == "aws-access-key"][0]
    assert text[aws["start"]:aws["end"]] == "AKIAIOSFODNN7EXAMPLE"

def test_mask_never_returns_full_value():
    assert "7830002293" not in detect.mask("7830002293")

def test_redact_replaces_span_with_category_tag():
    text = "cmd out: AKIAIOSFODNN7EXAMPLE done"
    fs = detect.scan_text(text)
    out = detect.redact(text, fs)
    assert "AKIAIOSFODNN7EXAMPLE" not in out
    assert "[REDACTED:secrets]" in out

def test_has_block_true_for_block_severity():
    assert detect.has_block(detect.scan_text("AKIAIOSFODNN7EXAMPLE"))

def test_has_block_false_for_clean_text():
    assert not detect.has_block(detect.scan_text("just normal code x=1"))

def test_redact_handles_crisscrossing_overlap():
    """Test that overlapping spans are merged and no plaintext leaks."""
    text = "0123456789abcdefghij"  # 20 chars
    findings = [
        {"rule": "test1", "category": "sec", "severity": "block", "start": 0, "end": 10, "value": "0123456789", "masked": "01…", "description": "test"},
        {"rule": "test2", "category": "pii", "severity": "block", "start": 5, "end": 20, "value": "56789abcdefghij", "masked": "56…", "description": "test"},
    ]
    redacted = detect.redact(text, findings)
    # The original text should not remain as a substring
    assert "0123456789abcdefghij" not in redacted, f"Original text leaked: {redacted}"
    # Should have exactly one redacted span (merged)
    redacted_count = redacted.count("[REDACTED:")
    assert redacted_count == 1, f"Expected 1 redacted span, got {redacted_count}"
    # Check that the redacted span is correctly formed
    assert "[REDACTED:sec]" in redacted or "[REDACTED:pii]" in redacted, f"Expected redacted tag not found: {redacted}"

def test_scan_text_truncates_on_byte_length():
    """Test that scan_text respects max_bytes as UTF-8 byte length, not char count."""
    # Cyrillic char (e.g. 'й') is 2 bytes in UTF-8
    # Build a string where the secret appears AFTER byte cap
    cyrillic_char = "й"  # 2 bytes in UTF-8
    max_bytes = 100
    # Fill with Cyrillic up to ~100 bytes (50 chars * 2 bytes each)
    prefix = cyrillic_char * 50  # ~100 bytes
    # Add space + secret (space is needed for word boundary to match the AWS key regex)
    secret = " AKIAIOSFODNN7EXAMPLE"  # This should be truncated away
    text_over_cap = prefix + secret

    # Verify secret is there before cap (with large max_bytes)
    fs_before = detect.scan_text(text_over_cap, max_bytes=5_000_000)
    assert any(f["rule"] == "aws-access-key" for f in fs_before), "Secret should be found with large max_bytes"

    # Verify secret is truncated away when at byte cap
    fs_at_cap = detect.scan_text(text_over_cap, max_bytes=max_bytes)
    assert not any(f["rule"] == "aws-access-key" for f in fs_at_cap), "Secret should be truncated away at byte cap"

def test_mask_hides_short_values():
    """Test that mask hides at least one character even for very short values."""
    # Mask should not return the full value for any length
    assert detect.mask("a") != "a"
    assert "a" not in detect.mask("a") or detect.mask("a") == "…"

    assert detect.mask("ab") != "ab"
    assert detect.mask("ab") != "ab"
    # Ensure the original string doesn't appear verbatim
    result = detect.mask("ab")
    assert result != "ab", f"mask('ab') should not return 'ab', got {result}"

def test_scan_text_oversize_line_returns_promptly_and_blocks():
    """A pathologically long single line (no newlines) must not be run through
    the regex catalog (ReDoS risk) — it should be flagged as one oversize-line
    block finding instead, and scan_text must return quickly."""
    huge_line = "a" * 200_000
    start = time.monotonic()
    fs = detect.scan_text(huge_line)
    elapsed = time.monotonic() - start
    assert elapsed < 2.0, f"scan_text took too long on oversize line: {elapsed}s"
    oversize = [f for f in fs if f["rule"] == "oversize-line"]
    assert len(oversize) == 1
    assert oversize[0]["severity"] == "block"
    assert oversize[0]["value"] == ""
    assert oversize[0]["start"] == 0
    assert oversize[0]["end"] == len(huge_line)

def test_scan_text_normal_line_still_finds_url_with_credentials():
    """Bounding the regex quantifiers must not break detection of a normal
    credentialed URL on an ordinary-length line."""
    text = "see https://user:pass@host.example.com/x for details\n"
    fs = detect.scan_text(text)
    hits = [f for f in fs if f["rule"] == "url-with-credentials"]
    assert len(hits) == 1
    assert text[hits[0]["start"]:hits[0]["end"]] == "https://user:pass@host.example.com/x"

def test_url_without_credentials_still_not_matched():
    fs = detect.scan_text("see https://host.example.com/x for details\n")
    assert not any(f["rule"] == "url-with-credentials" for f in fs)
