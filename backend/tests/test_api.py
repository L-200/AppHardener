"""Testes de integração da API AppHardener (P1 - Fase 1 e Fase 2)."""

from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import threading

import httpx
import pytest
from fastapi.testclient import TestClient

from backend.config import CONTRACTS_DIR
from backend.main import app
from backend.routers import scan as scan_router
from engine import load_checklist
from scanner import ScannerRequestError


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    """Cria cliente de teste isolado apontando para um banco SQLite temporário."""
    db_file = tmp_path / "test_apphardener.db"
    monkeypatch.setenv("APPHARDENER_DB_PATH", str(db_file))
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture()
def local_target_server() -> Iterator[tuple[str, dict[str, bool]]]:
    """Sobe um servidor HTTP local em 127.0.0.1 com modo alternável (vulnerável/endurecido)."""
    state = {"hardened": False}

    class TargetHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            if state["hardened"]:
                self.send_header(
                    "Content-Security-Policy",
                    "default-src 'self'; script-src 'self'; object-src 'none'",
                )
                self.send_header("X-Frame-Options", "DENY")
                self.send_header(
                    "Strict-Transport-Security",
                    "max-age=31536000; includeSubDomains",
                )
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header(
                    "Referrer-Policy",
                    "strict-origin-when-cross-origin",
                )
                self.send_header(
                    "Set-Cookie",
                    "demo_session=securetoken; Path=/; HttpOnly; Secure; SameSite=Strict",
                )
            else:
                self.send_header("X-Powered-By", "DemoFramework/1.0")
                self.send_header("Set-Cookie", "demo_session=weaktoken; Path=/")
            self.end_headers()
            self.wfile.write(b"<html><body>Target</body></html>")

        def send_header(self, keyword: str, value: str) -> None:
            if state["hardened"] and keyword.lower() == "server":
                return
            super().send_header(keyword, value)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), TargetHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}", state
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_health_and_security_headers(client: TestClient) -> None:
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["Content-Security-Policy"] == "default-src 'self'"
    assert response.headers["Referrer-Policy"] == "strict-origin-when-cross-origin"
    assert response.headers["Cache-Control"] == "no-store"


def test_frontend_static_serving_and_security_headers(client: TestClient) -> None:
    index_resp = client.get("/")
    assert index_resp.status_code == 200
    assert "text/html" in index_resp.headers["content-type"]
    assert "AppHardener" in index_resp.text
    assert index_resp.headers["X-Frame-Options"] == "DENY"
    assert index_resp.headers["Content-Security-Policy"] == "default-src 'self'"

    css_resp = client.get("/css/style.css")
    assert css_resp.status_code == 200
    assert "text/css" in css_resp.headers["content-type"]

    api_js_resp = client.get("/js/api.js")
    assert api_js_resp.status_code == 200
    assert "API_BASE_URL" in api_js_resp.text

    app_js_resp = client.get("/js/app.js")
    assert app_js_resp.status_code == 200
    assert "viewChecklist" in app_js_resp.text

    # Documentação interna da pasta frontend/ não deve ficar exposta
    assert client.get("/README.md").status_code == 404
    # Rotas inexistentes da API continuam retornando 404 JSON
    missing_api = client.get("/api/inexistente")
    assert missing_api.status_code == 404
    assert "detail" in missing_api.json()


def test_application_crud_and_persistence(client: TestClient) -> None:
    payload = {
        "nome": "Portal Acadêmico Demo",
        "url": "http://127.0.0.1:5000",
        "descricao": "Aplicação web de demonstração para diagnóstico e hardening.",
        "stack": "Python / Flask / SQLite",
    }
    create_resp = client.post("/api/apps", json=payload)
    assert create_resp.status_code == 201
    created = create_resp.json()
    assert created["id"] == 1
    assert created["nome"] == payload["nome"]
    assert created["url"] == "http://127.0.0.1:5000"
    assert created["descricao"] == payload["descricao"]
    assert created["stack"] == payload["stack"]
    assert created["criada_em"].endswith("Z")

    list_resp = client.get("/api/apps")
    assert list_resp.status_code == 200
    assert len(list_resp.json()) == 1

    get_resp = client.get("/api/apps/1")
    assert get_resp.status_code == 200
    assert get_resp.json()["nome"] == "Portal Acadêmico Demo"

    patch_resp = client.patch(
        "/api/apps/1",
        json={"nome": "Portal Acadêmico v2", "stack": "Python / FastAPI"},
    )
    assert patch_resp.status_code == 200
    assert patch_resp.json()["nome"] == "Portal Acadêmico v2"
    assert patch_resp.json()["stack"] == "Python / FastAPI"

    del_resp = client.delete("/api/apps/1")
    assert del_resp.status_code == 204
    assert client.get("/api/apps/1").status_code == 404


def test_application_validation_rejects_invalid_url_and_short_name(
    client: TestClient,
) -> None:
    bad_url = client.post(
        "/api/apps",
        json={"nome": "App Inseguro", "url": "javascript:alert(1)"},
    )
    assert bad_url.status_code == 422

    short_name = client.post(
        "/api/apps",
        json={"nome": "A", "url": "http://127.0.0.1:8080"},
    )
    assert short_name.status_code == 422


def test_checklist_endpoint_integrates_engine(client: TestClient) -> None:
    resp = client.get("/api/checklist")
    assert resp.status_code == 200
    items = resp.json()
    expected = load_checklist()
    assert items == expected
    assert len(items) >= 20

    checklist_fixture = json.loads(
        (CONTRACTS_DIR / "checklist.json").read_text(encoding="utf-8")
    )
    expected_keys = set(checklist_fixture[0].keys())
    for item in items:
        assert set(item.keys()) == expected_keys

    # Filtro opcional por categoria
    headers_resp = client.get(
        "/api/checklist", params={"categoria": "Headers de Segurança"}
    )
    assert headers_resp.status_code == 200
    headers_items = headers_resp.json()
    assert len(headers_items) >= 5
    assert all(item["categoria"] == "Headers de Segurança" for item in headers_items)


def test_findings_crud_filters_history_and_cascade(client: TestClient) -> None:
    app_resp = client.post(
        "/api/apps",
        json={"nome": "Sistema Alvo", "url": "http://127.0.0.1:3000"},
    )
    app_id = app_resp.json()["id"]

    f1_resp = client.post(
        f"/api/apps/{app_id}/findings",
        json={
            "item_id": "SEC-01",
            "titulo": "Segredo hardcoded em config.py",
            "descricao": "Chave JWT fixa encontrada no código.",
            "severidade": "critica",
            "prioridade": 1,
            "status": "aberto",
            "recomendacao": "Mover segredo para variável de ambiente.",
        },
    )
    assert f1_resp.status_code == 201
    f1 = f1_resp.json()
    assert f1["id"] == 1
    assert f1["severidade"] == "critica"
    assert f1["prioridade"] == 1
    assert f1["status"] == "aberto"

    f2_resp = client.post(
        f"/api/apps/{app_id}/findings",
        json={
            "item_id": "HDR-01",
            "titulo": "Ausência de Content-Security-Policy",
            "descricao": "Header CSP não enviado.",
            "severidade": "media",
            "recomendacao": "Configurar CSP restritivo.",
        },
    )
    assert f2_resp.status_code == 201
    f2 = f2_resp.json()
    assert f2["prioridade"] == 3  # prioridade default para severidade 'media'

    # Filtrar por severidade e por categoria (integrada ao engine/)
    crit_list = client.get(
        f"/api/apps/{app_id}/findings", params={"severidade": "critica"}
    )
    assert crit_list.status_code == 200
    assert len(crit_list.json()) == 1
    assert crit_list.json()[0]["item_id"] == "SEC-01"

    cat_list = client.get(
        f"/api/apps/{app_id}/findings",
        params={"categoria": "Headers de Segurança"},
    )
    assert cat_list.status_code == 200
    assert len(cat_list.json()) == 1
    assert cat_list.json()[0]["item_id"] == "HDR-01"

    # Atualizar status do achado 1: aberto -> em_correcao -> corrigido
    upd1 = client.patch(
        f"/api/apps/{app_id}/findings/{f1['id']}",
        json={"status": "em_correcao"},
    )
    assert upd1.status_code == 200
    assert upd1.json()["status"] == "em_correcao"

    upd2 = client.patch(
        f"/api/apps/{app_id}/findings/{f1['id']}",
        json={"status": "corrigido"},
    )
    assert upd2.status_code == 200
    assert upd2.json()["status"] == "corrigido"

    hist_resp = client.get(f"/api/apps/{app_id}/findings/{f1['id']}/history")
    assert hist_resp.status_code == 200
    history = hist_resp.json()
    assert len(history) == 3
    assert history[0]["status_anterior"] is None
    assert history[0]["status_novo"] == "aberto"
    assert history[1]["status_anterior"] == "aberto"
    assert history[1]["status_novo"] == "em_correcao"
    assert history[2]["status_anterior"] == "em_correcao"
    assert history[2]["status_novo"] == "corrigido"

    del_f2 = client.delete(f"/api/apps/{app_id}/findings/{f2['id']}")
    assert del_f2.status_code == 204
    assert len(client.get(f"/api/apps/{app_id}/findings").json()) == 1


def test_answers_generate_and_sync_findings_via_engine(client: TestClient) -> None:
    app_id = client.post(
        "/api/apps",
        json={"nome": "App Integrado", "url": "http://127.0.0.1:8001"},
    ).json()["id"]

    # Achado manual (sem item_id) deve permanecer intacto nas sincronizações de checklist
    manual_finding = client.post(
        f"/api/apps/{app_id}/findings",
        json={
            "titulo": "Achado manual complementar",
            "descricao": "Observação fora do checklist padrão.",
            "severidade": "baixa",
            "recomendacao": "Revisar configuração manualmente.",
        },
    ).json()

    # 1. Item desconhecido deve retornar 422 sem persistir parcialmente
    invalid_resp = client.put(
        f"/api/apps/{app_id}/answers",
        json=[
            {"item_id": "AUTH-01", "resposta": "ok", "origem": "manual"},
            {"item_id": "INEXISTENTE-99", "resposta": "falha", "origem": "manual"},
        ],
    )
    assert invalid_resp.status_code == 422
    assert client.get(f"/api/apps/{app_id}/answers").json() == []

    # 2. Salvar respostas válidas (incluindo aliases e tentativa de app_id divergente no corpo)
    save_resp = client.put(
        f"/api/apps/{app_id}/answers",
        json=[
            {
                "app_id": 999,
                "item_id": "AUTH-01",
                "resposta": "ok",
                "origem": "manual",
                "evidencia": "Argon2id configurado.",
            },
            {
                "app_id": 999,
                "item_id": "SEC-01",
                "resposta": "falha",
                "origem": "manual",
                "evidencia": "SECRET_KEY hardcoded.",
            },
            {
                "app_id": 999,
                "item_id": "VAL-01",
                "resposta": "falha",
                "origem": "manual",
                "evidencia": "Concatenação SQL em busca.",
            },
            {
                "app_id": 999,
                "item_id": "ERR-02",
                "resposta": "não se aplica",
                "origem": "manual",
                "evidencia": "Sem fluxo de login.",
            },
            {
                "app_id": 999,
                "item_id": "NET-02",
                "resposta": "não verificado",
                "origem": "manual",
                "evidencia": "",
            },
        ],
    )
    assert save_resp.status_code == 200
    saved_answers = {a["item_id"]: a for a in save_resp.json()}
    assert all(a["app_id"] == app_id for a in saved_answers.values())
    assert saved_answers["ERR-02"]["resposta"] == "nao_se_aplica"
    assert saved_answers["NET-02"]["resposta"] == "nao_verificado"

    findings = client.get(f"/api/apps/{app_id}/findings").json()
    by_item = {f["item_id"]: f for f in findings}
    assert set(by_item.keys()) == {None, "SEC-01", "VAL-01"}
    assert by_item["SEC-01"]["severidade"] == "critica"
    assert by_item["SEC-01"]["prioridade"] == 1
    assert "SECRET_KEY hardcoded." in by_item["SEC-01"]["descricao"]
    assert by_item["VAL-01"]["severidade"] == "critica"
    assert by_item["VAL-01"]["prioridade"] == 1

    # 3. Avançar SEC-01 para 'em_correcao' e re-enviar respostas: não deve duplicar nem resetar status
    sec_id = by_item["SEC-01"]["id"]
    val_id = by_item["VAL-01"]["id"]
    client.patch(f"/api/apps/{app_id}/findings/{sec_id}", json={"status": "em_correcao"})

    resave_resp = client.put(
        f"/api/apps/{app_id}/answers",
        json=[
            {
                "item_id": "SEC-01",
                "resposta": "falha",
                "origem": "manual",
                "evidencia": "SECRET_KEY ainda presente em settings.py.",
            },
            {
                "item_id": "VAL-01",
                "resposta": "ok",
                "origem": "manual",
                "evidencia": "Migrado para consultas parametrizadas.",
            },
        ],
    )
    assert resave_resp.status_code == 200

    updated_findings = {
        f["item_id"]: f for f in client.get(f"/api/apps/{app_id}/findings").json()
    }
    assert updated_findings["SEC-01"]["id"] == sec_id
    assert updated_findings["SEC-01"]["status"] == "em_correcao"
    assert "settings.py" in updated_findings["SEC-01"]["descricao"]
    assert updated_findings["VAL-01"]["id"] == val_id
    assert updated_findings["VAL-01"]["status"] == "corrigido"
    assert updated_findings[None]["id"] == manual_finding["id"]

    # Histórico de VAL-01 deve registrar aberto -> corrigido
    val_history = client.get(f"/api/apps/{app_id}/findings/{val_id}/history").json()
    assert [entry["status_novo"] for entry in val_history] == ["aberto", "corrigido"]

    # 3.5 Reenviar resposta 'falha' idêntica para achado já 'corrigido' não deve reabri-lo
    client.put(
        f"/api/apps/{app_id}/answers",
        json=[
            {
                "item_id": "HDR-02",
                "resposta": "falha",
                "origem": "scanner",
                "evidencia": "Header X-Frame-Options ausente.",
            }
        ],
    )
    hdr02_id = next(
        f["id"]
        for f in client.get(f"/api/apps/{app_id}/findings").json()
        if f["item_id"] == "HDR-02"
    )
    client.patch(f"/api/apps/{app_id}/findings/{hdr02_id}", json={"status": "corrigido"})
    client.put(
        f"/api/apps/{app_id}/answers",
        json=[
            {
                "item_id": "HDR-02",
                "resposta": "falha",
                "origem": "scanner",
                "evidencia": "Header X-Frame-Options ausente.",
            }
        ],
    )
    assert client.get(f"/api/apps/{app_id}/findings/{hdr02_id}").json()["status"] == "corrigido"

    # 4. Regressão em VAL-01 (ok -> falha) deve reabrir o achado e registrar histórico
    client.put(
        f"/api/apps/{app_id}/answers",
        json=[
            {
                "item_id": "VAL-01",
                "resposta": "falha",
                "origem": "manual",
                "evidencia": "Nova rota concatenando filtro SQL.",
            }
        ],
    )
    reopened = client.get(f"/api/apps/{app_id}/findings/{val_id}").json()
    assert reopened["status"] == "aberto"
    val_history = client.get(f"/api/apps/{app_id}/findings/{val_id}/history").json()
    assert [entry["status_novo"] for entry in val_history] == [
        "aberto",
        "corrigido",
        "aberto",
    ]

    # 5. Marcar SEC-01 como nao_se_aplica remove o achado correspondente
    client.put(
        f"/api/apps/{app_id}/answers",
        json=[{"item_id": "SEC-01", "resposta": "nao_se_aplica", "origem": "manual"}],
    )
    assert client.get(f"/api/apps/{app_id}/findings/{sec_id}").status_code == 404


def test_scan_endpoint_and_end_to_end_before_after_hardening(
    client: TestClient,
    local_target_server: tuple[str, dict[str, bool]],
) -> None:
    target_url, target_state = local_target_server

    # 1. Cadastrar aplicação apontando para o alvo local
    app_data = client.post(
        "/api/apps",
        json={
            "nome": "Demo Local Integrada",
            "url": target_url,
            "stack": "Python / HTTP",
        },
    ).json()
    app_id = app_data["id"]

    # 2. Rodar scanner passivo no modo vulnerável (padrão persist=False não altera o banco)
    scan_resp = client.post(f"/api/apps/{app_id}/scan")
    assert scan_resp.status_code == 200
    scan_results = scan_resp.json()
    assert len(scan_results) == 8
    assert all(item["app_id"] == app_id for item in scan_results)
    assert all(item["origem"] == "scanner" for item in scan_results)
    assert client.get(f"/api/apps/{app_id}/answers").json() == []
    assert client.get(f"/api/apps/{app_id}/findings").json() == []

    by_id = {item["item_id"]: item for item in scan_results}
    for item_id in (
        "HDR-01",
        "HDR-02",
        "HDR-03",
        "HDR-04",
        "HDR-05",
        "AUTH-03",
        "NET-01",
        "DATA-01",
    ):
        assert by_id[item_id]["resposta"] == "falha"

    # 3. Salvar respostas retornadas pelo scanner (simulando o botão 'Salvar e gerar achados')
    put_resp = client.put(f"/api/apps/{app_id}/answers", json=scan_results)
    assert put_resp.status_code == 200

    findings_before = client.get(f"/api/apps/{app_id}/findings").json()
    assert len(findings_before) == 8
    assert all(f["status"] == "aberto" for f in findings_before)

    # Resumo consolidado usa as categorias reais do engine/ (sem cair em 'Geral')
    summary_before = client.get(f"/api/apps/{app_id}/summary").json()
    assert summary_before["percentual_atendido"] == 0.0
    assert summary_before["total_itens_avaliados"] == 8
    assert summary_before["total_achados"] == 8
    assert summary_before["por_status"] == {
        "aberto": 8,
        "em_correcao": 0,
        "corrigido": 0,
    }
    assert "Geral" not in summary_before["por_categoria"]
    assert summary_before["por_categoria"]["Headers de Segurança"]["falha"] == 5
    assert summary_before["por_categoria"]["Autenticação"]["falha"] == 1
    assert summary_before["por_categoria"]["Superfície de Rede"]["falha"] == 1
    assert summary_before["por_categoria"]["Dados Sensíveis"]["falha"] == 1

    # 4. Endurecer o alvo local e re-executar com persist=True (antes -> depois)
    target_state["hardened"] = True
    scan_after_resp = client.post(
        f"/api/apps/{app_id}/scan",
        params={"persist": "true"},
    )
    assert scan_after_resp.status_code == 200
    after_by_id = {item["item_id"]: item for item in scan_after_resp.json()}
    for item_id in ("HDR-01", "HDR-02", "HDR-03", "HDR-04", "HDR-05", "AUTH-03", "NET-01"):
        assert after_by_id[item_id]["resposta"] == "ok"
    assert after_by_id["DATA-01"]["resposta"] == "falha"

    summary_after = client.get(f"/api/apps/{app_id}/summary").json()
    assert summary_after["percentual_atendido"] == 87.5
    assert summary_after["total_itens_avaliados"] == 8
    assert summary_after["total_achados"] == 8
    assert summary_after["por_status"] == {
        "aberto": 1,
        "em_correcao": 0,
        "corrigido": 7,
    }
    assert summary_after["por_categoria"]["Headers de Segurança"]["ok"] == 5


def test_scan_endpoint_error_handling(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # App inexistente -> 404
    assert client.post("/api/apps/999/scan").status_code == 404

    app_id = client.post(
        "/api/apps",
        json={"nome": "Alvo Indisponível", "url": "http://127.0.0.1:59999"},
    ).json()["id"]

    # Erro de conexão -> 502
    def raise_connect_error(url: str, *, app_id: int | None = None) -> list[dict[str, object]]:
        raise ScannerRequestError(f"Falha ao consultar '{url}': conexão recusada")

    monkeypatch.setattr(scan_router, "run_checks", raise_connect_error)
    err_resp = client.post(f"/api/apps/{app_id}/scan")
    assert err_resp.status_code == 502
    assert "Falha ao consultar" in err_resp.json()["detail"]

    # Timeout -> 504
    def raise_timeout_error(url: str, *, app_id: int | None = None) -> list[dict[str, object]]:
        cause = httpx.ReadTimeout("timed out")
        raise ScannerRequestError(f"Falha ao consultar '{url}': timeout") from cause

    monkeypatch.setattr(scan_router, "run_checks", raise_timeout_error)
    timeout_resp = client.post(f"/api/apps/{app_id}/scan")
    assert timeout_resp.status_code == 504
    assert "timeout" in timeout_resp.json()["detail"]


def test_contracts_compatibility_end_to_end(client: TestClient) -> None:
    """Garante que o fluxo integrado consome e produz exatamente os formatos de contracts/*.json."""
    apps_fixture = json.loads(
        (CONTRACTS_DIR / "applications.json").read_text(encoding="utf-8")
    )
    answers_fixture = json.loads(
        (CONTRACTS_DIR / "answers.json").read_text(encoding="utf-8")
    )
    findings_fixture = json.loads(
        (CONTRACTS_DIR / "findings.json").read_text(encoding="utf-8")
    )
    summary_fixture = json.loads(
        (CONTRACTS_DIR / "summary.json").read_text(encoding="utf-8")
    )

    # 1. Cadastrar aplicação a partir do fixture
    app_input = {
        k: v for k, v in apps_fixture[0].items() if k not in ("id", "criada_em")
    }
    app_resp = client.post("/api/apps", json=app_input)
    assert app_resp.status_code == 201
    app_data = app_resp.json()
    assert set(app_data.keys()) == set(apps_fixture[0].keys())
    app_id = app_data["id"]

    # 2. Salvar respostas do fixture -> gera automaticamente os 3 achados via engine.evaluate()
    ans_resp = client.put(f"/api/apps/{app_id}/answers", json=answers_fixture)
    assert ans_resp.status_code == 200
    assert ans_resp.json() == answers_fixture

    generated_findings = client.get(f"/api/apps/{app_id}/findings").json()
    assert len(generated_findings) == len(findings_fixture) == 3
    assert [f["id"] for f in generated_findings] == [1, 2, 3]
    assert [f["item_id"] for f in generated_findings] == ["SEC-01", "HDR-01", "HDR-02"]
    assert [f["severidade"] for f in generated_findings] == ["critica", "media", "baixa"]
    assert [f["prioridade"] for f in generated_findings] == [1, 2, 3]
    for finding in generated_findings:
        assert set(finding.keys()) == set(findings_fixture[0].keys())
        assert finding["app_id"] == app_id
        assert finding["status"] == "aberto"

    # 3. Atualizar status dos achados para reproduzir o cenário de contracts/findings.json
    client.patch(f"/api/apps/{app_id}/findings/2", json={"status": "em_correcao"})
    client.patch(f"/api/apps/{app_id}/findings/3", json={"status": "corrigido"})

    # 4. Consultar resumo consolidado e comparar exatamente com contracts/summary.json
    sum_resp = client.get(f"/api/apps/{app_id}/summary")
    assert sum_resp.status_code == 200
    assert sum_resp.json() == summary_fixture


def test_sql_injection_payload_is_stored_safely(client: TestClient) -> None:
    malicious_name = "App'); DROP TABLE applications; --"
    resp = client.post(
        "/api/apps",
        json={"nome": malicious_name, "url": "http://127.0.0.1:9000"},
    )
    assert resp.status_code == 201
    assert resp.json()["nome"] == malicious_name

    apps_list = client.get("/api/apps").json()
    assert len(apps_list) == 1
    assert apps_list[0]["nome"] == malicious_name
