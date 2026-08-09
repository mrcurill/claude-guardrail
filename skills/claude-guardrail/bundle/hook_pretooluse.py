#!/usr/bin/env python3
"""PreToolUse: блокирует Bash-команды с признаками эксфильтрации данных.
Чтение чувствительных путей закрывается permissions.deny; здесь — исходящая
передача и дампы. Список DANGEROUS расширяется итеративно."""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hooklib

DANGEROUS = [
    (re.compile(r"\bcurl\b.*(-F|--form|-T|--upload-file|-d\b|--data)"), "curl с загрузкой данных"),
    (re.compile(r"\bwget\b.*--post"), "wget POST"),
    (re.compile(r"\b(pg_dump|mysqldump|mongodump)\b"), "дамп базы данных"),
    (re.compile(r"\bbase64\b\s+[^|]*(\.env|\.pem|\.key|id_rsa)\b"), "base64 секретного файла"),
    (re.compile(r"\b(scp|rsync)\b.*@"), "исходящая передача файлов"),
]


def main(event):
    if event.get("tool_name") != "Bash":
        sys.exit(0)
    cmd = (event.get("tool_input") or {}).get("command", "") or ""
    for rx, why in DANGEROUS:
        if rx.search(cmd):
            hooklib.audit("PreToolUse", "Bash", "blocked",
                          [{"rule": "bash-exfil", "masked": why}],
                          session=event.get("session_id", ""))
            hooklib.emit_pretool_deny(
                "Барьер утечек: команда похожа на вывод данных наружу ({}). "
                "Заблокировано.".format(why))
    sys.exit(0)


if __name__ == "__main__":
    hooklib.run_hook(main)
