"""Маски и валидаторы контрольных сумм российских документов и идентификаторов.

Единый источник правды: используется и встроенным fallback-слоем сканера
(scan.py), и Presidio-распознавателями (presidio_recognizers.py). Только stdlib.

Алгоритмы контрольных чисел сверены с первоисточниками:
- ИНН 10/12: веса ФНС; % 11 % 10.
- СНИЛС: КонсультантПлюс, cons_doc_LAW_142584 (сумма позиционных весов 9..1).
- ОГРН 13 / ОГРНИП 15: остаток от деления на 11 / 13, затем % 10.
- Карта: алгоритм Луна.

Regex дают форму (shape), валидатор отсеивает случайные совпадения по
контрольной сумме. Для документов без контрольной суммы (паспорт, КПП, БИК)
validate=None и требуется контекстное слово (context) — иначе слишком шумно.
"""
import re


# --- Валидаторы контрольных сумм ---

def validate_inn(value):
    d = re.sub(r"\D", "", value)
    if len(d) == 10:
        w = (2, 4, 10, 3, 5, 9, 4, 6, 8)
        return sum(int(x) * k for x, k in zip(d, w)) % 11 % 10 == int(d[9])
    if len(d) == 12:
        w11 = (7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
        w12 = (3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8)
        c11 = sum(int(x) * k for x, k in zip(d, w11)) % 11 % 10
        c12 = sum(int(x) * k for x, k in zip(d, w12)) % 11 % 10
        return c11 == int(d[10]) and c12 == int(d[11])
    return False


def validate_snils(value):
    d = re.sub(r"\D", "", value)
    if len(d) != 11:
        return False
    total = sum(int(x) * (9 - i) for i, x in enumerate(d[:9]))
    if total < 100:
        control = total
    elif total in (100, 101):
        control = 0
    else:
        control = total % 101
        if control == 100:
            control = 0
    return control == int(d[9:])


def validate_ogrn(value):
    d = re.sub(r"\D", "", value)
    if len(d) != 13:
        return False
    return int(d[:12]) % 11 % 10 == int(d[12])


def validate_ogrnip(value):
    d = re.sub(r"\D", "", value)
    if len(d) != 15:
        return False
    return int(d[:14]) % 13 % 10 == int(d[14])


def validate_luhn(value):
    d = re.sub(r"\D", "", value)
    if len(d) < 13 or len(d) > 19:
        return False
    total, parity = 0, len(d) % 2
    for i, ch in enumerate(d):
        n = int(ch)
        if i % 2 == parity:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


# --- Каталог сущностей ---
# id            — идентификатор правила (общий для всех слоёв)
# entity        — имя сущности для Presidio (UPPER_SNAKE)
# category      — pii | data
# severity      — block | review
# regex         — форма (str, RE2-совместимый: без lookaround)
# validate      — callable(str)->bool или None
# context       — слова-подсказки; обязательны, если validate is None
# description   — человекочитаемое описание

RU_ENTITIES = [
    {
        "id": "ru-inn",
        "entity": "RU_INN",
        "category": "pii",
        "severity": "block",
        "regex": r"\b\d{12}\b|\b\d{10}\b",
        "validate": validate_inn,
        "context": ["инн", "inn"],
        "description": "ИНН (валидирован по контрольной сумме)",
    },
    {
        "id": "ru-snils",
        "entity": "RU_SNILS",
        "category": "pii",
        "severity": "block",
        "regex": r"\b\d{3}-\d{3}-\d{3}[ -]\d{2}\b|\b\d{11}\b",
        "validate": validate_snils,
        "context": ["снилс", "snils"],
        "description": "СНИЛС (валидирован по контрольной сумме)",
    },
    {
        "id": "ru-ogrn",
        "entity": "RU_OGRN",
        "category": "pii",
        "severity": "review",
        "regex": r"\b\d{13}\b",
        "validate": validate_ogrn,
        "context": ["огрн", "ogrn"],
        "description": "ОГРН (валидирован по контрольной сумме)",
    },
    {
        "id": "ru-ogrnip",
        "entity": "RU_OGRNIP",
        "category": "pii",
        "severity": "review",
        "regex": r"\b\d{15}\b",
        "validate": validate_ogrnip,
        "context": ["огрнип", "ogrnip"],
        "description": "ОГРНИП (валидирован по контрольной сумме)",
    },
    {
        "id": "ru-passport",
        "entity": "RU_PASSPORT",
        "category": "pii",
        "severity": "block",
        "regex": r"\b\d{2}[ ]?\d{2}[ ]?\d{6}\b",
        "validate": None,
        "context": ["паспорт", "серия", "passport"],
        "description": "Паспорт РФ (серия+номер; контрольной суммы нет — по контексту)",
    },
    {
        "id": "ru-kpp",
        "entity": "RU_KPP",
        "category": "pii",
        "severity": "review",
        "regex": r"\b\d{4}[0-9A-Z]{2}\d{3}\b",
        "validate": None,
        "context": ["кпп", "kpp"],
        "description": "КПП (контрольной суммы нет — по контексту)",
    },
    {
        "id": "ru-bik",
        "entity": "RU_BIK",
        "category": "pii",
        "severity": "review",
        "regex": r"\b04\d{7}\b",
        "validate": None,
        "context": ["бик", "bik"],
        "description": "БИК банка (контрольной суммы нет — по контексту)",
    },
    {
        "id": "ru-account",
        "entity": "RU_BANK_ACCOUNT",
        "category": "pii",
        "severity": "review",
        "regex": r"\b\d{20}\b",
        "validate": None,
        "context": ["счет", "счёт", "р/с", "к/с", "account", "iban"],
        "description": "Расчётный/корр. счёт (20 цифр — по контексту)",
    },
    {
        "id": "card-pan",
        "entity": "CREDIT_CARD",
        "category": "pii",
        "severity": "block",
        "regex": r"\b(?:\d[ -]?){12,18}\d\b",
        "validate": validate_luhn,
        "context": [],
        "description": "Номер платёжной карты (валидирован по алгоритму Луна)",
    },
    {
        "id": "ru-phone",
        "entity": "RU_PHONE",
        "category": "pii",
        "severity": "review",
        "regex": r"(?:\+7|8)[ (\-]?\d{3}[ )\-]?\d{3}[ \-]?\d{2}[ \-]?\d{2}",
        "validate": None,
        "context": [],
        "description": "Российский номер телефона",
    },
]


def context_ok(entity, line):
    """True, если контекст не требуется или найдено слово-подсказка в строке."""
    if not entity["context"]:
        return True
    low = line.lower()
    return any(kw in low for kw in entity["context"])


def scan_line(line):
    """Прогон строки по всем RU-сущностям. Возвращает список находок:
    (id, category, severity, value, description)."""
    out = []
    for ent in RU_ENTITIES:
        for m in re.finditer(ent["regex"], line):
            value = m.group(0)
            if ent["validate"] is not None:
                if not ent["validate"](value):
                    continue
            elif not context_ok(ent, line):
                continue
            out.append((ent["id"], ent["category"], ent["severity"], value,
                        ent["description"]))
    return out
