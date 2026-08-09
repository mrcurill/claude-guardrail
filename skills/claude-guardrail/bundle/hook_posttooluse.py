#!/usr/bin/env python3
"""PostToolUse: чистит вывод инструмента до отправки в модель.
Bash-вывод — вымарываем (транзиентный). Read/Edit/Write — блокируем
(нельзя тихо маскировать: модель может записать [REDACTED] обратно в файл).
block-severity — всегда стоп."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import detect
import hooklib

REDACT_TOOLS = {"Bash", "BashOutput"}
BLOCK_TOOLS = {"Read", "Edit", "Write", "NotebookEdit"}


_TEXT_KEYS = ("stdout", "content", "output", "text", "result", "stderr")


def _extract_from_dict(d, _depth=0):
    """Собирает текстовые куски из словаря по известным ключам, включая
    один уровень вложенности (например {"file": {"content": "..."}})."""
    parts = []
    for k in _TEXT_KEYS:
        v = d.get(k)
        if isinstance(v, str):
            parts.append(v)
    # известная вложенная форма Read: {"file": {"content"/"text": "..."}}
    file_val = d.get("file")
    if isinstance(file_val, dict):
        for k in _TEXT_KEYS:
            v = file_val.get(k)
            if isinstance(v, str):
                parts.append(v)
    if _depth < 1:
        for v in d.values():
            if isinstance(v, dict) and v is not file_val:
                nested = _extract_from_dict(v, _depth=_depth + 1)
                if nested:
                    parts.append(nested)
            elif isinstance(v, list):
                for item in v:
                    if isinstance(item, str):
                        parts.append(item)
                    elif isinstance(item, dict):
                        nested = _extract_from_dict(item, _depth=_depth + 1)
                        if nested:
                            parts.append(nested)
    return "\n".join(parts)


def _extract_output(event):
    """Достаёт текст вывода из события независимо от формы поля."""
    resp = event.get("tool_response")
    if resp is None:
        resp = event.get("tool_output")
    if isinstance(resp, str):
        return resp
    if isinstance(resp, dict):
        return _extract_from_dict(resp)
    if resp is None:
        return ""
    return str(resp)


def _response_present(event):
    """True если в событии реально пришёл tool_response/tool_output (не
    None, не пустая строка, не пустой словарь) — т.е. есть что разбирать."""
    resp = event.get("tool_response")
    if resp is None:
        resp = event.get("tool_output")
    if resp is None:
        return False
    if isinstance(resp, str) and resp == "":
        return False
    if isinstance(resp, dict) and not resp:
        return False
    return True


def main(event):
    tool = event.get("tool_name", "")
    text = _extract_output(event)
    session = event.get("session_id", "")

    if not text and _response_present(event):
        # Ответ инструмента присутствует, но мы не смогли извлечь из него
        # текст — fail-closed: не пропускаем непроверенное вслепую.
        if tool in BLOCK_TOOLS or tool in REDACT_TOOLS:
            hooklib.audit("PostToolUse", tool, "blocked-unparsed", [], session=session)
            hooklib.emit_block(
                "Барьер утечек: не удалось разобрать вывод инструмента {} — "
                "заблокировано из осторожности (fail-closed).".format(tool))
        sys.exit(0)

    text_bytes = len(text.encode("utf-8")) if text else 0
    if text_bytes > detect.MAX_BYTES:
        hooklib.audit("PostToolUse", tool, "blocked-oversize", [], session=session)
        hooklib.emit_block(
            "Барьер утечек: вывод {} превышает лимит сканирования ({} байт) — "
            "заблокирован.".format(tool, text_bytes))

    findings = detect.scan_text(text)
    if not findings:
        sys.exit(0)

    if detect.has_block(findings) or tool in BLOCK_TOOLS:
        hooklib.audit("PostToolUse", tool, "blocked", findings, session=session)
        items = ", ".join("{} ({})".format(f["masked"], f["rule"]) for f in findings)
        hooklib.emit_block(
            "Барьер утечек: в выводе {} обнаружено чувствительное — {}. "
            "Отправка в модель заблокирована.".format(tool, items))

    if tool in REDACT_TOOLS:
        hooklib.audit("PostToolUse", tool, "redacted", findings, session=session)
        hooklib.emit_posttool_redact(detect.redact(text, findings))

    # прочие инструменты с review-находками — консервативно блокируем
    hooklib.audit("PostToolUse", tool, "blocked", findings, session=session)
    hooklib.emit_block("Барьер утечек: обнаружено чувствительное в выводе {}.".format(tool))


if __name__ == "__main__":
    hooklib.run_hook(main)
