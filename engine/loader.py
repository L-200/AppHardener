"""Carregamento e validação do checklist de segurança em YAML (Módulo P2)."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import re
from typing import Any

import yaml

DEFAULT_CHECKLIST_PATH = Path(__file__).resolve().parent / "checklist.yaml"

VALID_SEVERITIES: tuple[str, ...] = ("critica", "alta", "media", "baixa")
VALID_IMPACTS: tuple[str, ...] = ("alto", "medio", "baixo")
VALID_EFFORTS: tuple[str, ...] = ("baixo", "medio", "alto")

MIN_ITEM_ID_LENGTH = 2
MAX_ITEM_ID_LENGTH = 50
MIN_TITLE_LENGTH = 3
MAX_TITLE_LENGTH = 200
MAX_DESCRIPTION_LENGTH = 2000
MIN_RECOMMENDATION_LENGTH = 3
MAX_RECOMMENDATION_LENGTH = 2000

_ITEM_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]*$")

CONTRACT_CHECKLIST_FIELDS: tuple[str, ...] = (
    "id",
    "categoria",
    "pergunta",
    "referencia",
    "severidade_base",
    "recomendacao",
)


@dataclass(frozen=True)
class ChecklistDefinition:
    """Representação interna completa de um item do checklist YAML."""

    id: str
    categoria: str
    pergunta: str
    referencia: str
    severidade_base: str
    recomendacao: str
    titulo_achado: str
    descricao_achado: str
    impacto: str
    esforco: str

    def to_contract_dict(self) -> dict[str, str]:
        """Serializa o item no formato exato de contracts/checklist.json."""
        return {
            "id": self.id,
            "categoria": self.categoria,
            "pergunta": self.pergunta,
            "referencia": self.referencia,
            "severidade_base": self.severidade_base,
            "recomendacao": self.recomendacao,
        }


def _require_non_empty_str(raw: dict[str, Any], field_name: str, index: int) -> str:
    value = raw.get(field_name)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(
            f"Item #{index + 1} do checklist possui campo obrigatório inválido ou vazio: '{field_name}'."
        )
    return value.strip()


def _validate_enum(
    value: str,
    allowed: tuple[str, ...],
    field_name: str,
    item_id: str,
) -> str:
    normalized = value.strip().lower()
    if normalized not in allowed:
        raise ValueError(
            f"Item '{item_id}' possui valor inválido para '{field_name}': '{value}'. "
            f"Valores aceitos: {', '.join(allowed)}."
        )
    return normalized


def _validate_length(
    value: str,
    *,
    min_len: int,
    max_len: int,
    field_name: str,
    item_id: str,
) -> str:
    if len(value) < min_len or len(value) > max_len:
        raise ValueError(
            f"Item '{item_id}' possui '{field_name}' fora do limite do contrato "
            f"({min_len}..{max_len} caracteres; obtido: {len(value)})."
        )
    return value


def _validate_item_id(item_id: str) -> str:
    _validate_length(
        item_id,
        min_len=MIN_ITEM_ID_LENGTH,
        max_len=MAX_ITEM_ID_LENGTH,
        field_name="id",
        item_id=item_id,
    )
    if not _ITEM_ID_PATTERN.match(item_id):
        raise ValueError(
            f"Item '{item_id}' possui 'id' fora do padrão permitido "
            "(use apenas letras, números, '-' ou '_')."
        )
    return item_id


def load_checklist_definitions(
    checklist_path: str | Path | None = None,
) -> list[ChecklistDefinition]:
    """Lê e valida o arquivo YAML do checklist, retornando definições completas."""
    path = Path(checklist_path) if checklist_path is not None else DEFAULT_CHECKLIST_PATH
    if not path.is_file():
        raise FileNotFoundError(f"Arquivo de checklist não encontrado: {path}")

    raw_text = path.read_text(encoding="utf-8")
    data = yaml.safe_load(raw_text)

    if isinstance(data, dict):
        raw_items = data.get("items")
    elif isinstance(data, list):
        raw_items = data
    else:
        raise ValueError("O YAML do checklist deve conter um objeto com chave 'items' ou uma lista.")

    if not isinstance(raw_items, list) or not raw_items:
        raise ValueError("O checklist YAML deve conter uma lista não vazia de itens.")

    definitions: list[ChecklistDefinition] = []
    seen_ids: set[str] = set()

    for idx, entry in enumerate(raw_items):
        if not isinstance(entry, dict):
            raise ValueError(f"Item #{idx + 1} do checklist deve ser um mapeamento YAML.")

        item_id = _validate_item_id(_require_non_empty_str(entry, "id", idx))
        if item_id in seen_ids:
            raise ValueError(f"ID duplicado encontrado no checklist: '{item_id}'.")
        seen_ids.add(item_id)

        categoria = _require_non_empty_str(entry, "categoria", idx)
        pergunta = _require_non_empty_str(entry, "pergunta", idx)
        referencia = _require_non_empty_str(entry, "referencia", idx)
        severidade_base = _validate_enum(
            _require_non_empty_str(entry, "severidade_base", idx),
            VALID_SEVERITIES,
            "severidade_base",
            item_id,
        )
        recomendacao = _validate_length(
            _require_non_empty_str(entry, "recomendacao", idx),
            min_len=MIN_RECOMMENDATION_LENGTH,
            max_len=MAX_RECOMMENDATION_LENGTH,
            field_name="recomendacao",
            item_id=item_id,
        )

        titulo_achado = _validate_length(
            (
                entry["titulo_achado"].strip()
                if isinstance(entry.get("titulo_achado"), str) and entry["titulo_achado"].strip()
                else f"Falha no controle {item_id} ({categoria})"
            ),
            min_len=MIN_TITLE_LENGTH,
            max_len=MAX_TITLE_LENGTH,
            field_name="titulo_achado",
            item_id=item_id,
        )
        descricao_achado = _validate_length(
            (
                entry["descricao_achado"].strip()
                if isinstance(entry.get("descricao_achado"), str)
                and entry["descricao_achado"].strip()
                else pergunta
            ),
            min_len=1,
            max_len=MAX_DESCRIPTION_LENGTH,
            field_name="descricao_achado",
            item_id=item_id,
        )

        raw_impacto = entry.get("impacto", "medio")
        if not isinstance(raw_impacto, str):
            raise ValueError(f"Item '{item_id}' possui 'impacto' inválido.")
        impacto = _validate_enum(raw_impacto, VALID_IMPACTS, "impacto", item_id)

        raw_esforco = entry.get("esforco", "medio")
        if not isinstance(raw_esforco, str):
            raise ValueError(f"Item '{item_id}' possui 'esforco' inválido.")
        esforco = _validate_enum(raw_esforco, VALID_EFFORTS, "esforco", item_id)

        definitions.append(
            ChecklistDefinition(
                id=item_id,
                categoria=categoria,
                pergunta=pergunta,
                referencia=referencia,
                severidade_base=severidade_base,
                recomendacao=recomendacao,
                titulo_achado=titulo_achado,
                descricao_achado=descricao_achado,
                impacto=impacto,
                esforco=esforco,
            )
        )

    return definitions


def load_checklist(checklist_path: str | Path | None = None) -> list[dict[str, str]]:
    """Carrega o checklist YAML e devolve lista de ChecklistItem conforme contracts/checklist.json."""
    definitions = load_checklist_definitions(checklist_path=checklist_path)
    return [definition.to_contract_dict() for definition in definitions]
