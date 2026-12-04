"""Motor de avaliação de respostas, cálculo de severidade e prioridade (Módulo P2)."""

from __future__ import annotations

from pathlib import Path
import re
from typing import Any

from engine.loader import (
    ChecklistDefinition,
    MAX_DESCRIPTION_LENGTH,
    load_checklist_definitions,
)

SEVERITY_WEIGHTS: dict[str, int] = {
    "critica": 4,
    "alta": 3,
    "media": 2,
    "baixa": 1,
}

SEVERITY_SORT_RANK: dict[str, int] = {
    "critica": 0,
    "alta": 1,
    "media": 2,
    "baixa": 3,
}

IMPACT_WEIGHTS: dict[str, int] = {
    "alto": 3,
    "medio": 2,
    "baixo": 1,
}

# Correções de baixo esforço recebem bônus de priorização (quick wins)
EFFORT_ADJUSTMENTS: dict[str, int] = {
    "baixo": 1,
    "medio": 0,
    "alto": -1,
}

ANSWER_ALIASES: dict[str, str] = {
    "ok": "ok",
    "falha": "falha",
    "nao_se_aplica": "nao_se_aplica",
    "não_se_aplica": "nao_se_aplica",
    "não se aplica": "nao_se_aplica",
    "nao se aplica": "nao_se_aplica",
    "nao_verificado": "nao_verificado",
    "não_verificado": "nao_verificado",
    "não verificado": "nao_verificado",
    "nao verificado": "nao_verificado",
}

VALID_ORIGINS: frozenset[str] = frozenset({"manual", "scanner"})

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]+")
_EVIDENCE_PREFIX_RE = re.compile(r"^evid[eê]ncia\s*:\s*", re.IGNORECASE)


def calculate_priority_score(
    severidade: str,
    impacto: str = "medio",
    esforco: str = "medio",
) -> int:
    """Calcula pontuação composta considerando severidade, impacto e esforço de correção.

    Fórmula:
        score = (peso_severidade * 2) + peso_impacto + ajuste_esforco

    Faixa teórica: 2 (baixa/baixo/alto esforço) até 12 (critica/alto/baixo esforço).
    """
    sev = severidade.strip().lower()
    imp = impacto.strip().lower()
    esf = esforco.strip().lower()

    if sev not in SEVERITY_WEIGHTS:
        raise ValueError(f"Severidade inválida: '{severidade}'.")
    if imp not in IMPACT_WEIGHTS:
        raise ValueError(f"Impacto inválido: '{impacto}'.")
    if esf not in EFFORT_ADJUSTMENTS:
        raise ValueError(f"Esforço inválido: '{esforco}'.")

    return (SEVERITY_WEIGHTS[sev] * 2) + IMPACT_WEIGHTS[imp] + EFFORT_ADJUSTMENTS[esf]


def calculate_priority(
    severidade: str,
    impacto: str = "medio",
    esforco: str = "medio",
) -> int:
    """Mapeia severidade, impacto e esforço para prioridade inteira de 1 (urgente) a 4 (baixa).

    Critérios:
    - Prioridade 1 (Imediata): score >= 10 (críticas ou altas de alto impacto e baixo esforço)
    - Prioridade 2 (Alta):     7 <= score <= 9
    - Prioridade 3 (Média):    4 <= score <= 6
    - Prioridade 4 (Baixa):    score <= 3
    """
    score = calculate_priority_score(severidade=severidade, impacto=impacto, esforco=esforco)
    if score >= 10:
        return 1
    if score >= 7:
        return 2
    if score >= 4:
        return 3
    return 4


def _normalize_answer_value(raw_value: Any, item_id: str) -> str:
    if not isinstance(raw_value, str):
        raise ValueError(f"Resposta do item '{item_id}' deve ser uma string.")
    cleaned = " ".join(raw_value.strip().lower().split())
    normalized = ANSWER_ALIASES.get(cleaned)
    if normalized is None:
        raise ValueError(
            f"Valor de resposta inválido para o item '{item_id}': '{raw_value}'. "
            "Valores aceitos: ok, falha, nao_se_aplica, nao_verificado."
        )
    return normalized


def _normalize_origin(raw_origin: Any, item_id: str) -> str:
    if raw_origin is None:
        return "manual"
    if not isinstance(raw_origin, str):
        raise ValueError(f"Origem do item '{item_id}' deve ser uma string.")
    normalized = raw_origin.strip().lower()
    if normalized not in VALID_ORIGINS:
        raise ValueError(
            f"Origem inválida para o item '{item_id}': '{raw_origin}'. "
            "Valores aceitos: manual, scanner."
        )
    return normalized


def _normalize_app_id(raw_app_id: Any, item_id: str) -> int | None:
    if raw_app_id is None:
        return None
    if isinstance(raw_app_id, bool) or not isinstance(raw_app_id, int) or raw_app_id < 1:
        raise ValueError(f"Campo 'app_id' do item '{item_id}' deve ser um inteiro positivo.")
    return raw_app_id


def _clean_evidence(evidencia: str) -> str:
    sanitized = _CONTROL_CHARS_RE.sub(" ", evidencia)
    collapsed = " ".join(sanitized.split())
    return _EVIDENCE_PREFIX_RE.sub("", collapsed).strip()


def _build_description(definition: ChecklistDefinition, evidencia: str) -> str:
    base = definition.descricao_achado.strip()
    evidence_clean = _clean_evidence(evidencia)
    if not evidence_clean:
        full_description = base
    else:
        separator = " " if base.endswith((".", "!", "?")) else ". "
        full_description = f"{base}{separator}Evidência: {evidence_clean}"

    if len(full_description) > MAX_DESCRIPTION_LENGTH:
        return full_description[: MAX_DESCRIPTION_LENGTH - 3].rstrip() + "..."
    return full_description


def evaluate(
    answers: list[dict[str, Any]],
    *,
    checklist_path: str | Path | None = None,
) -> list[dict[str, Any]]:
    """Avalia respostas do checklist e devolve achados (Finding) ordenados por prioridade.

    Regras de avaliação:
    - Apenas respostas com valor ``"falha"`` geram achados (com ``status: "aberto"``).
    - Respostas ``"ok"``, ``"nao_se_aplica"`` e ``"nao_verificado"`` não geram achados.
    - Caso existam múltiplas respostas para o mesmo ``(app_id, item_id)``, prevalece a última.
    - Os achados são ordenados da maior para a menor urgência (menor ``prioridade``, maior
      ``severidade``, maior pontuação composta e ``item_id``) e recebem ``id`` sequencial (1..N).
    """
    if not isinstance(answers, list):
        raise ValueError("O parâmetro 'answers' deve ser uma lista de dicionários.")

    definitions = load_checklist_definitions(checklist_path=checklist_path)
    definitions_by_id: dict[str, ChecklistDefinition] = {d.id: d for d in definitions}

    # Consolida respostas mantendo a última ocorrência para cada (app_id, item_id)
    latest_answers: dict[tuple[int | None, str], dict[str, Any]] = {}

    for idx, answer in enumerate(answers):
        if not isinstance(answer, dict):
            raise ValueError(f"Resposta #{idx + 1} deve ser um dicionário.")

        raw_item_id = answer.get("item_id")
        if not isinstance(raw_item_id, str) or not raw_item_id.strip():
            raise ValueError(f"Resposta #{idx + 1} não contém 'item_id' válido.")
        item_id = raw_item_id.strip()

        if item_id not in definitions_by_id:
            raise ValueError(f"Item de checklist desconhecido: '{item_id}'.")

        app_id = _normalize_app_id(answer.get("app_id"), item_id)
        resposta = _normalize_answer_value(answer.get("resposta"), item_id)
        origem = _normalize_origin(answer.get("origem", "manual"), item_id)

        raw_evidencia = answer.get("evidencia", "")
        if raw_evidencia is None:
            evidencia = ""
        elif isinstance(raw_evidencia, str):
            evidencia = raw_evidencia.strip()
        else:
            raise ValueError(f"Campo 'evidencia' do item '{item_id}' deve ser uma string.")

        latest_answers[(app_id, item_id)] = {
            "app_id": app_id,
            "item_id": item_id,
            "resposta": resposta,
            "origem": origem,
            "evidencia": evidencia,
        }

    scored_findings: list[tuple[tuple[int, int, int, str, bool, int], dict[str, Any]]] = []

    for entry in latest_answers.values():
        if entry["resposta"] != "falha":
            continue

        definition = definitions_by_id[entry["item_id"]]
        severidade = definition.severidade_base
        score = calculate_priority_score(
            severidade=severidade,
            impacto=definition.impacto,
            esforco=definition.esforco,
        )
        prioridade = calculate_priority(
            severidade=severidade,
            impacto=definition.impacto,
            esforco=definition.esforco,
        )

        finding = {
            "id": 0,  # Preenchido após ordenação
            "app_id": entry["app_id"],
            "item_id": definition.id,
            "titulo": definition.titulo_achado,
            "descricao": _build_description(definition, entry["evidencia"]),
            "severidade": severidade,
            "prioridade": prioridade,
            "status": "aberto",
            "recomendacao": definition.recomendacao,
        }
        sort_key = (
            prioridade,
            SEVERITY_SORT_RANK[severidade],
            -score,
            definition.id,
            entry["app_id"] is None,
            entry["app_id"] or 0,
        )
        scored_findings.append((sort_key, finding))

    scored_findings.sort(key=lambda pair: pair[0])

    findings: list[dict[str, Any]] = []
    for sequential_id, (_, finding) in enumerate(scored_findings, start=1):
        finding["id"] = sequential_id
        findings.append(finding)

    return findings
