"""Módulo engine (P2): carregamento do checklist YAML e motor de avaliação de achados."""

from engine.loader import (
    DEFAULT_CHECKLIST_PATH,
    ChecklistDefinition,
    load_checklist,
    load_checklist_definitions,
)
from engine.scoring import (
    PRIORITY_LABELS,
    PriorityAssessment,
    assess_priority,
    calculate_priority,
    calculate_priority_score,
    evaluate,
    get_checklist_stats,
    get_priority_label,
)

__all__ = [
    "DEFAULT_CHECKLIST_PATH",
    "PRIORITY_LABELS",
    "ChecklistDefinition",
    "PriorityAssessment",
    "assess_priority",
    "calculate_priority",
    "calculate_priority_score",
    "evaluate",
    "get_checklist_stats",
    "get_priority_label",
    "load_checklist",
    "load_checklist_definitions",
]
