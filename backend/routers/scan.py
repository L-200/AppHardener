"""Rota de execução do scanner passivo integrado ao módulo scanner (P4)."""

import sqlite3

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query, status

from backend import repositories
from backend.database import get_db
from backend.routers.apps import _require_app
from backend.schemas import AnswerIn, AnswerOut
from scanner import ETHICAL_USE_NOTICE, ScannerError, ScannerRequestError, run_checks

router = APIRouter(prefix="/api/apps/{app_id}/scan", tags=["Scanner"])


@router.post(
    "",
    response_model=list[AnswerOut],
    description=(
        "Executa verificações passivas na URL cadastrada da aplicação via módulo scanner (P4) "
        f"e retorna respostas no formato de Answer. {ETHICAL_USE_NOTICE}"
    ),
)
def scan_app(
    app_id: int,
    persist: bool = Query(
        default=False,
        description=(
            "Quando verdadeiro, salva automaticamente as respostas retornadas pelo scanner "
            "e sincroniza os achados correspondentes via motor engine (P2)."
        ),
    ),
    conn: sqlite3.Connection = Depends(get_db),
) -> list[AnswerOut]:
    app = _require_app(conn, app_id)

    try:
        raw_results = run_checks(app.url, app_id=app.id)
    except ValueError as exc:
        raise HTTPException(
            status_code=422,
            detail=str(exc),
        ) from exc
    except ScannerRequestError as exc:
        http_status = (
            status.HTTP_504_GATEWAY_TIMEOUT
            if isinstance(exc.__cause__, httpx.TimeoutException)
            else status.HTTP_502_BAD_GATEWAY
        )
        raise HTTPException(
            status_code=http_status,
            detail=str(exc),
        ) from exc
    except ScannerError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=str(exc),
        ) from exc

    validated_answers = [
        AnswerOut.model_validate({**result, "app_id": app.id})
        for result in raw_results
    ]

    if persist and validated_answers:
        answer_inputs = [
            AnswerIn.model_validate(answer.model_dump())
            for answer in validated_answers
        ]
        try:
            repositories.upsert_answers_and_sync_findings(conn, app.id, answer_inputs)
        except ValueError as exc:
            raise HTTPException(
                status_code=422,
                detail=str(exc),
            ) from exc

    return validated_answers
