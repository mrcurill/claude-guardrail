#!/usr/bin/env python3
"""UserPromptSubmit: сканирует ручную вставку, блокирует при находке.
Переписать промпт нельзя — только стоп с подсказкой."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import detect
import hooklib


def main(event):
    prompt = event.get("prompt", "") or ""
    findings = detect.scan_text(prompt)
    if not findings:
        sys.exit(0)
    hooklib.audit("UserPromptSubmit", "prompt", "blocked", findings,
                  session=event.get("session_id", ""))
    items = ", ".join("{} ({})".format(f["masked"], f["rule"]) for f in findings)
    hooklib.emit_block(
        "Барьер утечек: в промпте обнаружены чувствительные данные — {}. "
        "Уберите их и повторите (во внешнюю модель они не отправлены).".format(items))


if __name__ == "__main__":
    hooklib.run_hook(main)
