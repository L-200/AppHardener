"""Camada de persistência SQLite utilizando exclusivamente consultas parametrizadas"""

import json
import sqlite3
from datetime import datetime, timezone
from typing import Any

from backend.config import CONTRACTS_DIR
from backend.schemas import (
    AnswerIn,
    AnswerOut,
    AnswerValue,
    ApplicationCreate,
    ApplicationOut,
    ApplicationUpdate,
    AppSummaryOut,
    CategorySummaryCount,
    FindingCreate,
    FindingHistoryOut,
    FindingOut,
    FindingStatus,
    FindingStatusUpdate,
    SeverityLevel,
)
from engine import evaluate, load_checklist

def _utc_now_iso() -> str:
    # Retorna timestamp UTC
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

def _row_to_app(row: sqlite3.Row) -> ApplicationOut:
    return ApplicationOut(
        id=row["id"],
        nome=row["nome"],
        url=row["url"],
        descricao=row["descricao"],
        stack=row["stack"],
        criada_em=row["criada_em"],
    )

def _row_to_finding(row: sqlite3.Row) -> FindingOut:
    return FindingOut(
        id=row["id"],
        app_id=row["app_id"],
        item_id=row["item_id"],
        titulo=row["titulo"],
        descricao=row["descricao"],
        severidade=row["severidade"],
        prioridade=row["prioridade"],
        status=row["status"],
        recomendacao=row["recomendacao"],
    )

def _load_item_categories() -> dict[str, str]:
    """Carrega o mapeamento item_id -> categoria a partir do motor engine/ (com fallback para contracts/)."""
    try:
        items = load_checklist()
        return {
            str(item["id"]): str(item["categoria"])
            for item in items
            if isinstance(item, dict) and "id" in item and "categoria" in item
        }
    except (OSError, ValueError):
        checklist_file = CONTRACTS_DIR / "checklist.json"
        if not checklist_file.exists():
            return {}
        try:
            items = json.loads(checklist_file.read_text(encoding="utf-8"))
            return {
                str(item["id"]): str(item["categoria"])
                for item in items
                if isinstance(item, dict) and "id" in item and "categoria" in item
            }
        except (OSError, ValueError):
            return {}

# Applications CRUD

def list_applications(conn: sqlite3.Connection) -> list[ApplicationOut]:
    cursor = conn.execute(
        "SELECT id, nome, url, descricao, stack, criada_em FROM applications ORDER BY id ASC;"
    )
    return [_row_to_app(row) for row in cursor.fetchall()]

def get_application(conn: sqlite3.Connection, app_id: int) -> ApplicationOut | None:
    cursor = conn.execute(
        "SELECT id, nome, url, descricao, stack, criada_em FROM applications WHERE id = ?;",
        (app_id,),
    )
    row = cursor.fetchone()
    return _row_to_app(row) if row else None

def create_application(
    conn: sqlite3.Connection, payload: ApplicationCreate
) -> ApplicationOut:
    now = _utc_now_iso()
    cursor = conn.execute(
        """
        INSERT INTO applications (nome, url, descricao, stack, criada_em)
        VALUES (?, ?, ?, ?, ?);
        """,
        (payload.nome, payload.url, payload.descricao, payload.stack, now),
    )
    conn.commit()
    app_id = int(cursor.lastrowid)
    created = get_application(conn, app_id)
    assert created is not None
    return created

def update_application(
    conn: sqlite3.Connection, app_id: int, payload: ApplicationUpdate
) -> ApplicationOut | None:
    existing = get_application(conn, app_id)
    if existing is None:
        return None

    nome = payload.nome if payload.nome is not None else existing.nome
    url = payload.url if payload.url is not None else existing.url
    descricao = payload.descricao if payload.descricao is not None else existing.descricao
    stack = payload.stack if payload.stack is not None else existing.stack

    conn.execute(
        """
        UPDATE applications
        SET nome = ?, url = ?, descricao = ?, stack = ?
        WHERE id = ?;
        """,
        (nome, url, descricao, stack, app_id),
    )
    conn.commit()
    return get_application(conn, app_id)

def delete_application(conn: sqlite3.Connection, app_id: int) -> bool:
    cursor = conn.execute("DELETE FROM applications WHERE id = ?;", (app_id,))
    conn.commit()
    return cursor.rowcount > 0

# Findings CRUD & Status History

def list_findings(
    conn: sqlite3.Connection,
    app_id: int,
    severidade: SeverityLevel | None = None,
    status: FindingStatus | None = None,
    item_id: str | None = None,
    categoria: str | None = None,
) -> list[FindingOut]:
    query = """
        SELECT id, app_id, item_id, titulo, descricao, severidade, prioridade, status, recomendacao
        FROM findings
        WHERE app_id = ?
    """
    params: list[object] = [app_id]

    if severidade is not None:
        query += " AND severidade = ?"
        params.append(severidade)
    if status is not None:
        query += " AND status = ?"
        params.append(status)
    if item_id is not None:
        query += " AND item_id = ?"
        params.append(item_id)
    if categoria is not None:
        target_category = categoria.strip().lower()
        matching_item_ids = [
            cid
            for cid, cat in _load_item_categories().items()
            if cat.strip().lower() == target_category
        ]
        if not matching_item_ids:
            return []
        placeholders = ", ".join("?" for _ in matching_item_ids)
        query += f" AND item_id IN ({placeholders})"
        params.extend(matching_item_ids)

    query += """
        ORDER BY
            prioridade ASC,
            CASE severidade
                WHEN 'critica' THEN 0
                WHEN 'alta' THEN 1
                WHEN 'media' THEN 2
                WHEN 'baixa' THEN 3
                ELSE 4
            END ASC,
            id ASC;
    """
    cursor = conn.execute(query, tuple(params))
    return [_row_to_finding(row) for row in cursor.fetchall()]

def get_finding(
    conn: sqlite3.Connection, app_id: int, finding_id: int
) -> FindingOut | None:
    cursor = conn.execute(
        """
        SELECT id, app_id, item_id, titulo, descricao, severidade, prioridade, status, recomendacao
        FROM findings
        WHERE app_id = ? AND id = ?;
        """,
        (app_id, finding_id),
    )
    row = cursor.fetchone()
    return _row_to_finding(row) if row else None

def create_finding(
    conn: sqlite3.Connection, app_id: int, payload: FindingCreate
) -> FindingOut:
    now = _utc_now_iso()
    assert payload.prioridade is not None
    cursor = conn.execute(
        """
        INSERT INTO findings (
            app_id, item_id, titulo, descricao, severidade, prioridade, status, recomendacao, criado_em, atualizado_em
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
        """,
        (
            app_id,
            payload.item_id,
            payload.titulo,
            payload.descricao,
            payload.severidade,
            payload.prioridade,
            payload.status,
            payload.recomendacao,
            now,
            now,
        ),
    )
    finding_id = int(cursor.lastrowid)
    conn.execute(
        """
        INSERT INTO finding_status_history (finding_id, status_anterior, status_novo, alterado_em)
        VALUES (?, ?, ?, ?);
        """,
        (finding_id, None, payload.status, now),
    )
    conn.commit()
    created = get_finding(conn, app_id, finding_id)
    assert created is not None
    return created

def update_finding_status(
    conn: sqlite3.Connection,
    app_id: int,
    finding_id: int,
    payload: FindingStatusUpdate,
) -> FindingOut | None:
    existing = get_finding(conn, app_id, finding_id)
    if existing is None:
        return None

    now = _utc_now_iso()
    if existing.status != payload.status:
        conn.execute(
            """
            UPDATE findings
            SET status = ?, atualizado_em = ?
            WHERE app_id = ? AND id = ?;
            """,
            (payload.status, now, app_id, finding_id),
        )
        conn.execute(
            """
            INSERT INTO finding_status_history (finding_id, status_anterior, status_novo, alterado_em)
            VALUES (?, ?, ?, ?);
            """,
            (finding_id, existing.status, payload.status, now),
        )
        conn.commit()

    return get_finding(conn, app_id, finding_id)

def delete_finding(conn: sqlite3.Connection, app_id: int, finding_id: int) -> bool:
    cursor = conn.execute(
        "DELETE FROM findings WHERE app_id = ? AND id = ?;",
        (app_id, finding_id),
    )
    conn.commit()
    return cursor.rowcount > 0

def list_finding_history(
    conn: sqlite3.Connection, app_id: int, finding_id: int
) -> list[FindingHistoryOut] | None:
    if get_finding(conn, app_id, finding_id) is None:
        return None
    cursor = conn.execute(
        """
        SELECT id, finding_id, status_anterior, status_novo, alterado_em
        FROM finding_status_history
        WHERE finding_id = ?
        ORDER BY id ASC;
        """,
        (finding_id,),
    )
    return [
        FindingHistoryOut(
            id=row["id"],
            finding_id=row["finding_id"],
            status_anterior=row["status_anterior"],
            status_novo=row["status_novo"],
            alterado_em=row["alterado_em"],
        )
        for row in cursor.fetchall()
    ]

# Answers & Consolidated Summary

def upsert_answers(
    conn: sqlite3.Connection, app_id: int, answers: list[AnswerIn]
) -> list[AnswerOut]:
    """Salva respostas do checklist e sincroniza achados gerados por engine.evaluate()."""
    return upsert_answers_and_sync_findings(conn, app_id, answers)


def upsert_answers_and_sync_findings(
    conn: sqlite3.Connection, app_id: int, answers: list[AnswerIn]
) -> list[AnswerOut]:
    """Persiste respostas e gera/atualiza/encerra achados atomicamente via engine.evaluate()."""
    if not answers:
        return list_answers(conn, app_id)

    incoming_dicts = [
        {
            "app_id": app_id,
            "item_id": ans.item_id,
            "resposta": ans.resposta,
            "origem": ans.origem,
            "evidencia": ans.evidencia,
        }
        for ans in answers
    ]

    # Valida todos os item_id e calcula os achados via motor P2 antes de alterar o banco
    evaluated_incoming = evaluate(incoming_dicts)
    evaluated_by_item: dict[str, dict[str, Any]] = {
        str(finding["item_id"]): finding for finding in evaluated_incoming
    }

    previous_answers: dict[str, AnswerOut] = {
        ans.item_id: ans for ans in list_answers(conn, app_id)
    }
    submitted_by_item: dict[str, AnswerIn] = {}
    for ans in answers:
        submitted_by_item[ans.item_id] = ans

    existing_findings_by_item: dict[str, list[FindingOut]] = {}
    for finding in list_findings(conn, app_id):
        if finding.item_id:
            existing_findings_by_item.setdefault(finding.item_id, []).append(finding)

    now = _utc_now_iso()
    try:
        for ans in answers:
            conn.execute(
                """
                INSERT INTO answers (app_id, item_id, resposta, origem, evidencia, atualizado_em)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(app_id, item_id) DO UPDATE SET
                    resposta = excluded.resposta,
                    origem = excluded.origem,
                    evidencia = excluded.evidencia,
                    atualizado_em = excluded.atualizado_em;
                """,
                (app_id, ans.item_id, ans.resposta, ans.origem, ans.evidencia, now),
            )

        # 1. Cria ou atualiza achados de itens com resposta 'falha' na ordem de urgência do engine
        for generated in evaluated_incoming:
            item_id = str(generated["item_id"])
            new_ans = submitted_by_item[item_id]
            prev_ans = previous_answers.get(item_id)
            existing_list = existing_findings_by_item.get(item_id, [])

            if not existing_list:
                cursor = conn.execute(
                    """
                    INSERT INTO findings (
                        app_id, item_id, titulo, descricao, severidade, prioridade,
                        status, recomendacao, criado_em, atualizado_em
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                    """,
                    (
                        app_id,
                        item_id,
                        str(generated["titulo"]),
                        str(generated["descricao"]),
                        str(generated["severidade"]),
                        int(generated["prioridade"]),
                        "aberto",
                        str(generated["recomendacao"]),
                        now,
                        now,
                    ),
                )
                finding_id = int(cursor.lastrowid)
                conn.execute(
                    """
                    INSERT INTO finding_status_history (
                        finding_id, status_anterior, status_novo, alterado_em
                    )
                    VALUES (?, ?, ?, ?);
                    """,
                    (finding_id, None, "aberto", now),
                )
            else:
                is_regression_or_new_evidence = (
                    prev_ans is None
                    or prev_ans.resposta != "falha"
                    or prev_ans.evidencia != new_ans.evidencia
                )
                for existing in existing_list:
                    new_status: FindingStatus = existing.status
                    if existing.status == "corrigido" and is_regression_or_new_evidence:
                        new_status = "aberto"

                    conn.execute(
                        """
                        UPDATE findings
                        SET titulo = ?, descricao = ?, severidade = ?, prioridade = ?,
                            status = ?, recomendacao = ?, atualizado_em = ?
                        WHERE app_id = ? AND id = ?;
                        """,
                        (
                            str(generated["titulo"]),
                            str(generated["descricao"]),
                            str(generated["severidade"]),
                            int(generated["prioridade"]),
                            new_status,
                            str(generated["recomendacao"]),
                            now,
                            app_id,
                            existing.id,
                        ),
                    )
                    if new_status != existing.status:
                        conn.execute(
                            """
                            INSERT INTO finding_status_history (
                                finding_id, status_anterior, status_novo, alterado_em
                            )
                            VALUES (?, ?, ?, ?);
                            """,
                            (existing.id, existing.status, new_status, now),
                        )

        # 2. Atualiza ou remove achados cujos itens deixaram de estar em 'falha'
        for item_id, new_ans in submitted_by_item.items():
            if item_id in evaluated_by_item:
                continue

            existing_list = existing_findings_by_item.get(item_id, [])
            if not existing_list:
                continue

            prev_ans = previous_answers.get(item_id)

            if new_ans.resposta == "ok":
                for existing in existing_list:
                    if existing.status != "corrigido":
                        conn.execute(
                            """
                            UPDATE findings
                            SET status = ?, atualizado_em = ?
                            WHERE app_id = ? AND id = ?;
                            """,
                            ("corrigido", now, app_id, existing.id),
                        )
                        conn.execute(
                            """
                            INSERT INTO finding_status_history (
                                finding_id, status_anterior, status_novo, alterado_em
                            )
                            VALUES (?, ?, ?, ?);
                            """,
                            (existing.id, existing.status, "corrigido", now),
                        )
            elif new_ans.resposta == "nao_se_aplica" or (
                new_ans.resposta == "nao_verificado"
                and prev_ans is not None
                and prev_ans.resposta == "falha"
            ):
                for existing in existing_list:
                    conn.execute(
                        "DELETE FROM findings WHERE app_id = ? AND id = ?;",
                        (app_id, existing.id),
                    )

        conn.commit()
    except Exception:
        conn.rollback()
        raise

    return list_answers(conn, app_id)


def list_answers(conn: sqlite3.Connection, app_id: int) -> list[AnswerOut]:
    cursor = conn.execute(
        """
        SELECT app_id, item_id, resposta, origem, evidencia
        FROM answers
        WHERE app_id = ?
        ORDER BY id ASC;
        """,
        (app_id,),
    )
    return [
        AnswerOut(
            app_id=row["app_id"],
            item_id=row["item_id"],
            resposta=row["resposta"],
            origem=row["origem"],
            evidencia=row["evidencia"],
        )
        for row in cursor.fetchall()
    ]


def _effective_answer_status(
    ans: AnswerOut, linked_findings: list[FindingOut]
) -> AnswerValue:
    """Calcula a conformidade efetiva de uma resposta considerando seus achados vinculados."""
    if ans.resposta == "falha":
        if linked_findings and all(f.status == "corrigido" for f in linked_findings):
            return "ok"
        return "falha"
    if ans.resposta == "ok":
        if any(f.status != "corrigido" for f in linked_findings):
            return "falha"
        return "ok"
    return ans.resposta


def get_app_summary(conn: sqlite3.Connection, app_id: int) -> AppSummaryOut:
    por_severidade: dict[SeverityLevel, int] = {
        "critica": 0,
        "alta": 0,
        "media": 0,
        "baixa": 0,
    }
    por_status: dict[FindingStatus, int] = {
        "aberto": 0,
        "em_correcao": 0,
        "corrigido": 0,
    }

    findings = list_findings(conn, app_id)
    findings_by_item: dict[str, list[FindingOut]] = {}
    for finding in findings:
        por_severidade[finding.severidade] += 1
        por_status[finding.status] += 1
        if finding.item_id:
            findings_by_item.setdefault(finding.item_id, []).append(finding)

    total_achados = len(findings)
    answers = list_answers(conn, app_id)
    item_categories = _load_item_categories()
    por_categoria: dict[str, CategorySummaryCount] = {}

    if answers:
        effective_answers = [
            (ans, _effective_answer_status(ans, findings_by_item.get(ans.item_id, [])))
            for ans in answers
        ]
        avaliados = [
            (ans, eff) for ans, eff in effective_answers if eff != "nao_se_aplica"
        ]
        total_itens_avaliados = len(avaliados)
        ok_count = sum(1 for _, eff in avaliados if eff == "ok")
        percentual_atendido = (
            round((ok_count / total_itens_avaliados) * 100.0, 1)
            if total_itens_avaliados > 0
            else 0.0
        )

        for ans, eff in effective_answers:
            categoria = item_categories.get(ans.item_id, "Geral")
            if categoria not in por_categoria:
                por_categoria[categoria] = CategorySummaryCount()
            counts = por_categoria[categoria]
            if eff == "ok":
                counts.ok += 1
            elif eff == "falha":
                counts.falha += 1
            elif eff == "nao_se_aplica":
                counts.nao_se_aplica += 1
            elif eff == "nao_verificado":
                counts.nao_verificado += 1
    else:
        total_itens_avaliados = total_achados
        percentual_atendido = (
            round((por_status["corrigido"] / total_achados) * 100.0, 1)
            if total_achados > 0
            else 0.0
        )
        for finding in findings:
            categoria = (
                item_categories.get(finding.item_id, "Geral")
                if finding.item_id
                else "Geral"
            )
            if categoria not in por_categoria:
                por_categoria[categoria] = CategorySummaryCount()
            counts = por_categoria[categoria]
            if finding.status == "corrigido":
                counts.ok += 1
            else:
                counts.falha += 1

    return AppSummaryOut(
        app_id=app_id,
        percentual_atendido=percentual_atendido,
        total_itens_avaliados=total_itens_avaliados,
        total_achados=total_achados,
        por_severidade=por_severidade,
        por_status=por_status,
        por_categoria=por_categoria,
    )
