"""Motor de avaliação de respostas, cálculo de severidade e regra de prioridade final (Módulo P2)."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import re
from typing import Any

from engine.loader import (
    ChecklistDefinition,
    MAX_DESCRIPTION_LENGTH,
    VALID_EFFORTS,
    VALID_SEVERITIES,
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

EFFORT_SORT_RANK: dict[str, int] = {
    "baixo": 0,
    "medio": 1,
    "alto": 2,
}

# Achados confirmados passivamente pelo scanner têm precedência no desempate
ORIGIN_SORT_RANK: dict[str, int] = {
    "scanner": 0,
    "manual": 1,
}

PRIORITY_LABELS: dict[int, str] = {
    1: "Imediata",
    2: "Alta",
    3: "Média",
    4: "Baixa",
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
_OWASP_CODE_RE = re.compile(r"OWASP\s+(A\d{2}:2021)")


@dataclass(frozen=True)
class PriorityAssessment:
    """Resultado detalhado e auditável da regra de prioridade final."""

    severidade: str
    impacto: str
    esforco: str
    score: int
    prioridade: int
    rotulo: str
    quick_win: bool
    guardrail_aplicado: str | None
    justificativa: str


def get_priority_label(prioridade: int) -> str:
    """Retorna o rótulo textual correspondente à prioridade inteira (1 a 4)."""
    if isinstance(prioridade, bool) or prioridade not in PRIORITY_LABELS:
        raise ValueError(f"Prioridade inválida: '{prioridade}'. Valores aceitos: 1, 2, 3, 4.")
    return PRIORITY_LABELS[prioridade]


def _normalize_scoring_inputs(
    severidade: str,
    impacto: str = "medio",
    esforco: str = "medio",
) -> tuple[str, str, str]:
    if not isinstance(severidade, str):
        raise ValueError(f"Severidade inválida: '{severidade}'.")
    if not isinstance(impacto, str):
        raise ValueError(f"Impacto inválido: '{impacto}'.")
    if not isinstance(esforco, str):
        raise ValueError(f"Esforço inválido: '{esforco}'.")

    sev = severidade.strip().lower()
    imp = impacto.strip().lower()
    esf = esforco.strip().lower()

    if sev not in SEVERITY_WEIGHTS:
        raise ValueError(f"Severidade inválida: '{severidade}'.")
    if imp not in IMPACT_WEIGHTS:
        raise ValueError(f"Impacto inválido: '{impacto}'.")
    if esf not in EFFORT_ADJUSTMENTS:
        raise ValueError(f"Esforço inválido: '{esforco}'.")

    return sev, imp, esf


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
    sev, imp, esf = _normalize_scoring_inputs(
        severidade=severidade,
        impacto=impacto,
        esforco=esforco,
    )
    return (SEVERITY_WEIGHTS[sev] * 2) + IMPACT_WEIGHTS[imp] + EFFORT_ADJUSTMENTS[esf]


def assess_priority(
    severidade: str,
    impacto: str = "medio",
    esforco: str = "medio",
) -> PriorityAssessment:
    """Aplica a regra de prioridade final com faixas compostas e salvaguardas (guardrails).

    Faixas base por pontuação composta:
    - Prioridade 1 (Imediata): score >= 10
    - Prioridade 2 (Alta):     7 <= score <= 9
    - Prioridade 3 (Média):    4 <= score <= 6
    - Prioridade 4 (Baixa):    score <= 3

    Salvaguardas finais (guardrails):
    - Achados de severidade ``critica`` com impacto ``alto`` ou ``medio`` são mantidos em
      Prioridade 1 (Imediata), impedindo rebaixamento indevido por esforço alto.
    - Achados de severidade ``critica`` nunca ficam abaixo de Prioridade 2 (Alta).
    - Achados de severidade ``baixa`` nunca são promovidos acima de Prioridade 3 (Média).
    """
    sev, imp, esf = _normalize_scoring_inputs(
        severidade=severidade,
        impacto=impacto,
        esforco=esforco,
    )
    score = (SEVERITY_WEIGHTS[sev] * 2) + IMPACT_WEIGHTS[imp] + EFFORT_ADJUSTMENTS[esf]

    if score >= 10:
        prioridade = 1
    elif score >= 7:
        prioridade = 2
    elif score >= 4:
        prioridade = 3
    else:
        prioridade = 4

    guardrail: str | None = None
    if sev == "critica" and imp != "baixo" and prioridade > 1:
        prioridade = 1
        guardrail = "severidade_critica_prioridade_imediata"
    elif sev == "critica" and prioridade > 2:
        prioridade = 2
        guardrail = "severidade_critica_piso_alta"
    elif sev == "baixa" and prioridade < 3:
        prioridade = 3
        guardrail = "severidade_baixa_teto_media"

    quick_win = esf == "baixo"
    rotulo = PRIORITY_LABELS[prioridade]
    sev_weight = SEVERITY_WEIGHTS[sev]
    imp_weight = IMPACT_WEIGHTS[imp]
    esf_adj = EFFORT_ADJUSTMENTS[esf]
    esf_detail = f"{esf_adj:+d}, quick win" if quick_win else f"{esf_adj:+d}"

    justificativa = (
        f"Severidade {sev} ({sev_weight}x2={sev_weight * 2}) + impacto {imp} ({imp_weight}) "
        f"+ esforço {esf} ({esf_detail}) = score {score} -> Prioridade {prioridade} ({rotulo})."
    )
    if guardrail == "severidade_critica_prioridade_imediata":
        justificativa += (
            " Salvaguarda aplicada: falha crítica com impacto médio/alto permanece em Prioridade 1."
        )
    elif guardrail == "severidade_critica_piso_alta":
        justificativa += (
            " Salvaguarda aplicada: falha crítica nunca fica abaixo de Prioridade 2."
        )
    elif guardrail == "severidade_baixa_teto_media":
        justificativa += (
            " Salvaguarda aplicada: falha de severidade baixa tem teto em Prioridade 3."
        )

    return PriorityAssessment(
        severidade=sev,
        impacto=imp,
        esforco=esf,
        score=score,
        prioridade=prioridade,
        rotulo=rotulo,
        quick_win=quick_win,
        guardrail_aplicado=guardrail,
        justificativa=justificativa,
    )


def calculate_priority(
    severidade: str,
    impacto: str = "medio",
    esforco: str = "medio",
) -> int:
    """Mapeia severidade, impacto e esforço para prioridade inteira de 1 (urgente) a 4 (baixa)."""
    return assess_priority(severidade=severidade, impacto=impacto, esforco=esforco).prioridade


def get_checklist_stats(checklist_path: str | Path | None = None) -> dict[str, Any]:
    """Retorna estatísticas consolidadas do checklist (categorias, severidades, prioridades e OWASP)."""
    definitions = load_checklist_definitions(checklist_path=checklist_path)

    por_categoria: dict[str, int] = {}
    por_severidade: dict[str, int] = {sev: 0 for sev in VALID_SEVERITIES}
    por_prioridade: dict[int, int] = {prio: 0 for prio in PRIORITY_LABELS}
    por_esforco: dict[str, int] = {esf: 0 for esf in VALID_EFFORTS}
    owasp_codes: set[str] = set()
    quick_wins = 0

    for definition in definitions:
        por_categoria[definition.categoria] = por_categoria.get(definition.categoria, 0) + 1
        por_severidade[definition.severidade_base] += 1
        por_esforco[definition.esforco] += 1

        assessment = assess_priority(
            severidade=definition.severidade_base,
            impacto=definition.impacto,
            esforco=definition.esforco,
        )
        por_prioridade[assessment.prioridade] += 1
        if assessment.quick_win:
            quick_wins += 1

        match = _OWASP_CODE_RE.search(definition.referencia)
        if match:
            owasp_codes.add(match.group(1))

    return {
        "total_itens": len(definitions),
        "por_categoria": por_categoria,
        "por_severidade": por_severidade,
        "por_prioridade": por_prioridade,
        "por_esforco": por_esforco,
        "quick_wins": quick_wins,
        "owasp_top10_cobertos": sorted(owasp_codes),
    }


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
    - Os achados são ordenados da maior para a menor urgência seguindo a regra final:
      ``prioridade`` crescente, ``severidade`` decrescente, pontuação composta decrescente,
      origem confirmada por ``scanner`` antes de ``manual``, menor esforço (quick wins),
      ``item_id`` alfabético e ``app_id`` crescente, recebendo ``id`` sequencial (1..N).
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

    scored_findings: list[tuple[tuple[int, int, int, int, int, str, bool, int], dict[str, Any]]] = []

    for entry in latest_answers.values():
        if entry["resposta"] != "falha":
            continue

        definition = definitions_by_id[entry["item_id"]]
        severidade = definition.severidade_base
        assessment = assess_priority(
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
            "prioridade": assessment.prioridade,
            "status": "aberto",
            "recomendacao": definition.recomendacao,
        }
        sort_key = (
            assessment.prioridade,
            SEVERITY_SORT_RANK[severidade],
            -assessment.score,
            ORIGIN_SORT_RANK[entry["origem"]],
            EFFORT_SORT_RANK[definition.esforco],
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
