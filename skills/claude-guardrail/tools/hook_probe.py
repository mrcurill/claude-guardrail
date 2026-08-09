#!/usr/bin/env python3
"""Одноразовый пробник контракта хуков Claude Code (Task 1).

НИЧЕГО НЕ БЛОКИРУЕТ. Просто дописывает пришедший на stdin JSON в лог-файл,
чтобы увидеть РЕАЛЬНУЮ форму payload'а хуков на этой машине/версии CLI.
Всегда завершается с кодом 0 (не мешает работе) и не падает на любом входе.

Лог: ~/guardrail-probe.log (локально, наружу ничего не уходит).
После снятия проб — удалить и этот скрипт, и лог.
"""
import sys
import os
import json
import datetime

LOG = os.path.join(os.path.expanduser("~"), "guardrail-probe.log")


def main():
    raw = ""
    try:
        raw = sys.stdin.read()
    except Exception:
        raw = "<не удалось прочитать stdin>"

    # Пытаемся вытащить имя события/инструмента для удобства чтения лога.
    event = tool = "?"
    try:
        data = json.loads(raw)
        event = data.get("hook_event_name", "?")
        tool = data.get("tool_name", "-")
    except Exception:
        pass

    ts = datetime.datetime.now().isoformat(timespec="seconds")
    line = "\n===== {ts} | event={event} | tool={tool} =====\n{raw}\n".format(
        ts=ts, event=event, tool=tool, raw=raw)
    try:
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(line)
    except Exception:
        pass  # даже если лог недоступен — не мешаем работе CLI


if __name__ == "__main__":
    main()
    sys.exit(0)  # никогда не блокируем
