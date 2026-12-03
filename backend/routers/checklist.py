"""Rota de consulta do checklist de segurança integrado ao módulo engine (P2)."""

from fastapi import APIRouter, HTTPException, Query, status

from backend.schemas import ChecklistItemOut
from engine import load_checklist

router = APIRouter(prefix="/api/checklist", tags=["Checklist"])


@router.get("", response_model=list[ChecklistItemOut])
def get_checklist(
    categoria: str | None = Query(default=None),
) -> list[ChecklistItemOut]:
    """Retorna os itens do checklist de segurança carregados a partir de engine/."""
    try:
        raw_items = load_checklist()
    except (FileNotFoundError, OSError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Não foi possível carregar o checklist de segurança.",
        ) from exc

    items = [ChecklistItemOut.model_validate(item) for item in raw_items]
    if categoria is not None:
        target = categoria.strip().lower()
        items = [item for item in items if item.categoria.strip().lower() == target]
    return items
