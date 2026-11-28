"""Módulo engine (P2): carregamento do checklist YAML e motor de avaliação de achados."""

from engine.loader import (
    DEFAULT_CHECKLIST_PATH,
    ChecklistDefinition,
    load_checklist,
    load_checklist_definitions,
)
from engine.scoring import (
    calculate_priority,
    calculate_priority_score,
    evaluate,
)

__all__ = [
    "DEFAULT_CHECKLIST_PATH",
    "ChecklistDefinition",
    "calculate_priority",
    "calculate_priority_score",
    "evaluate",
    "load_checklist",
    "load_checklist_definitions",
]
