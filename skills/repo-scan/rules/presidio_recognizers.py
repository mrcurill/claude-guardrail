"""Кастомные распознаватели Presidio для российских документов.

Строятся из единого каталога ru_validators.RU_ENTITIES: regex даёт форму,
validate_result подключает проверку контрольной суммы (ИНН/СНИЛС/ОГРН/
ОГРНИП/карта) — то, что нельзя выразить в чистом regex/YAML.

Использование:
    from presidio_analyzer import AnalyzerEngine
    from presidio_recognizers import register_ru_recognizers
    analyzer = AnalyzerEngine()
    register_ru_recognizers(analyzer.registry)
    analyzer.analyze(text=..., language="ru", entities=[...])

Модуль импортируется опционально: если presidio_analyzer не установлен
(изолированный контур без пакета), scan.py использует встроенный fallback
на тех же правилах из ru_validators.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "scripts"))

from ru_validators import RU_ENTITIES  # noqa: E402

try:
    from presidio_analyzer import PatternRecognizer, Pattern
except ImportError:  # даём осмысленную ошибку, а не ImportError в середине
    PatternRecognizer = None
    Pattern = None


def _make_recognizer(ent):
    validate = ent["validate"]

    class _Rec(PatternRecognizer):
        def __init__(self):
            super().__init__(
                supported_entity=ent["entity"],
                patterns=[Pattern(name=ent["id"], regex=ent["regex"], score=0.6)],
                context=ent["context"] or None,
                supported_language="ru",
            )

        def validate_result(self, pattern_text):
            if validate is None:
                return None  # нет контрольной суммы — оставляем скор как есть
            return True if validate(pattern_text) else False

    _Rec.__name__ = "Ru{}Recognizer".format(ent["entity"].title().replace("_", ""))
    return _Rec()


def build_ru_recognizers():
    if PatternRecognizer is None:
        raise ImportError("presidio_analyzer не установлен")
    return [_make_recognizer(ent) for ent in RU_ENTITIES]


def register_ru_recognizers(registry):
    for rec in build_ru_recognizers():
        registry.add_recognizer(rec)
