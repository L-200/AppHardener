"""Testes de integração, segurança CSP/XSS e fluxo fim a fim do módulo frontend (P3 - Fase 2)."""

from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import re
import shutil
import subprocess
import threading

import pytest
from fastapi.testclient import TestClient

from backend.main import app

FRONTEND_DIR = Path(__file__).resolve().parent.parent
INDEX_HTML = FRONTEND_DIR / "index.html"
STYLE_CSS = FRONTEND_DIR / "css" / "style.css"
API_JS = FRONTEND_DIR / "js" / "api.js"
APP_JS = FRONTEND_DIR / "js" / "app.js"


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    """Cria cliente HTTP da aplicação integrada com banco SQLite isolado."""
    db_file = tmp_path / "test_frontend_integration.db"
    monkeypatch.setenv("APPHARDENER_DB_PATH", str(db_file))
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture()
def vulnerable_local_target() -> Iterator[str]:
    """Sobe um servidor HTTP local simples em 127.0.0.1 simulando um alvo vulnerável."""

    class VulnerableHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("X-Powered-By", "DemoApp/1.0")
            self.send_header("Set-Cookie", "demo_session=weak; Path=/")
            self.end_headers()
            self.wfile.write(b"<html><body>Alvo Local</body></html>")

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), VulnerableHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_frontend_assets_served_with_security_headers_and_no_private_leak(
    client: TestClient,
) -> None:
    for route, expected_mime in (
        ("/", "text/html"),
        ("/index.html", "text/html"),
        ("/css/style.css", "text/css"),
        ("/js/api.js", "javascript"),
        ("/js/app.js", "javascript"),
    ):
        response = client.get(route)
        assert response.status_code == 200, f"Falha ao servir {route}"
        assert expected_mime in response.headers["content-type"].lower()
        assert response.headers["Content-Security-Policy"] == "default-src 'self'"
        assert response.headers["X-Frame-Options"] == "DENY"
        assert response.headers["X-Content-Type-Options"] == "nosniff"
        assert response.headers["Referrer-Policy"] == "strict-origin-when-cross-origin"
        assert response.headers["Cache-Control"] == "no-store"

    # Arquivos internos do módulo frontend/ não devem ser expostos via HTTP
    assert client.get("/README.md").status_code == 404
    assert client.get("/tests/test_frontend.py").status_code == 404


def test_phase2_removed_mock_fixtures_and_targets_real_api() -> None:
    api_source = API_JS.read_text(encoding="utf-8")
    app_source = APP_JS.read_text(encoding="utf-8")

    # Constante de URL base preservada apontando para a mesma origem (FastAPI)
    assert "const API_BASE_URL = '';" in api_source

    # Nenhum fixture simulado ou fallback da Fase 1 permanece no cliente
    for forbidden_mock_token in (
        "FALLBACK_APPLICATIONS",
        "FALLBACK_CHECKLIST",
        "FALLBACK_ANSWERS",
        "FALLBACK_FINDINGS",
        "mockDb",
        "handleMockRequest",
        "IS_MOCK_MODE",
        "../contracts/",
        "Modo simulado",
    ):
        assert forbidden_mock_token not in api_source
        assert forbidden_mock_token not in app_source

    # Endpoints reais do contrato presentes no cliente HTTP
    for expected_endpoint in (
        "/health",
        "/api/apps",
        "/api/checklist",
        "/answers",
        "/findings",
        "/history",
        "/scan",
        "/summary",
    ):
        assert expected_endpoint in api_source


def test_frontend_respects_strict_csp_and_xss_hygiene() -> None:
    html_source = INDEX_HTML.read_text(encoding="utf-8")
    api_source = API_JS.read_text(encoding="utf-8")
    app_source = APP_JS.read_text(encoding="utf-8")

    # index.html sem recursos externos (CDN), scripts inline ou handlers inline
    assert not re.search(r"https?://", html_source, re.IGNORECASE)
    assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", html_source, re.IGNORECASE)
    assert not re.search(r"\son[a-z]+\s*=", html_source, re.IGNORECASE)
    assert not re.search(r"\sstyle\s*=", html_source, re.IGNORECASE)

    # JS sem sinks inseguros de XSS e sem estilos inline (.style.) bloqueados por CSP estrita
    for js_file, js_source in (("api.js", api_source), ("app.js", app_source)):
        code_without_comments = re.sub(r"//[^\n]*", "", js_source)
        for forbidden_pattern in (
            r"\.innerHTML\b",
            r"\.outerHTML\b",
            r"\binsertAdjacentHTML\b",
            r"\bdocument\.write\b",
            r"\beval\s*\(",
            r"\bnew\s+Function\b",
            r"\.style\.",
        ):
            assert not re.search(forbidden_pattern, code_without_comments), (
                f"Padrão incompatível com segurança/CSP ({forbidden_pattern}) encontrado em {js_file}"
            )

    # Aviso de uso ético mantido nas telas de cadastro e checklist
    assert "Uso ético" in app_source
    assert "sistemas próprios ou" in app_source


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js não instalado no ambiente")
def test_frontend_javascript_syntax_is_valid() -> None:
    for script in (API_JS, APP_JS):
        result = subprocess.run(
            ["node", "--check", str(script)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert result.returncode == 0, f"Erro de sintaxe em {script.name}: {result.stderr}"


def test_frontend_m2_end_to_end_api_flow(
    client: TestClient,
    vulnerable_local_target: str,
) -> None:
    """Valida a sequência real de chamadas HTTP feitas pelo frontend no fluxo M2 completo."""
    # 1. Verificação de saúde exibida na barra superior
    assert client.get("/health").json() == {"status": "ok"}

    # 2. Cadastro de aplicação + edição + consulta individual (GET /api/apps/{id})
    created = client.post(
        "/api/apps",
        json={
            "nome": "Portal Integrado P3",
            "url": vulnerable_local_target,
            "stack": "Python / FastAPI",
            "descricao": "Validação fim a fim da Fase 2.",
        },
    )
    assert created.status_code == 201
    app_id = created.json()["id"]

    fetched_app = client.get(f"/api/apps/{app_id}")
    assert fetched_app.status_code == 200
    assert fetched_app.json()["nome"] == "Portal Integrado P3"

    edited = client.patch(
        f"/api/apps/{app_id}",
        json={"nome": "Portal Integrado P3 (Atualizado)"},
    )
    assert edited.status_code == 200
    assert edited.json()["nome"] == "Portal Integrado P3 (Atualizado)"

    # 3. Carregamento do checklist real (25 itens do engine/) e respostas iniciais vazias
    checklist = client.get("/api/checklist").json()
    assert len(checklist) >= 25
    assert client.get(f"/api/apps/{app_id}/answers").json() == []

    # 4. Execução do scanner passivo (persist=false) e envio apenas dos itens preenchidos
    scan_resp = client.post(f"/api/apps/{app_id}/scan")
    assert scan_resp.status_code == 200
    scanned_answers = scan_resp.json()
    assert len(scanned_answers) == 8

    # Adiciona uma resposta manual 'ok' e uma 'nao_se_aplica', sem enviar os demais intocados
    submitted_payload = [
        *scanned_answers,
        {
            "app_id": app_id,
            "item_id": "AUTH-01",
            "resposta": "ok",
            "origem": "manual",
            "evidencia": "Hashing Argon2id confirmado.",
        },
        {
            "app_id": app_id,
            "item_id": "ERR-02",
            "resposta": "nao_se_aplica",
            "origem": "manual",
            "evidencia": "Aplicação sem fluxo de recuperação de senha.",
        },
    ]
    save_resp = client.put(f"/api/apps/{app_id}/answers", json=submitted_payload)
    assert save_resp.status_code == 200

    # 5. Listagem de achados, atualização de status, histórico e achado manual
    findings = client.get(f"/api/apps/{app_id}/findings").json()
    assert len(findings) == 8
    first_finding = findings[0]

    patch_resp = client.patch(
        f"/api/apps/{app_id}/findings/{first_finding['id']}",
        json={"status": "em_correcao"},
    )
    assert patch_resp.status_code == 200
    assert patch_resp.json()["status"] == "em_correcao"

    history_resp = client.get(
        f"/api/apps/{app_id}/findings/{first_finding['id']}/history"
    )
    assert history_resp.status_code == 200
    assert [h["status_novo"] for h in history_resp.json()] == ["aberto", "em_correcao"]

    manual_resp = client.post(
        f"/api/apps/{app_id}/findings",
        json={
            "titulo": "Endpoint de debug acessível sem autenticação",
            "descricao": "Rota /debug retornou HTTP 200 em ambiente de teste.",
            "severidade": "media",
            "recomendacao": "Remover rota de debug antes de publicar.",
        },
    )
    assert manual_resp.status_code == 201
    assert manual_resp.json()["item_id"] is None

    # 6. Painel e relatório: total_itens_avaliados deve considerar apenas os 9 avaliados
    #    (8 do scanner + AUTH-01 ok; ERR-02 nao_se_aplica excluído; 15 intocados não enviados)
    summary = client.get(f"/api/apps/{app_id}/summary").json()
    assert summary["total_itens_avaliados"] == 9
    assert summary["total_achados"] == 9
    assert summary["por_status"]["em_correcao"] == 1
    assert summary["percentual_atendido"] == 11.1

    # 7. Remoção de aplicação pela tela inicial
    delete_resp = client.delete(f"/api/apps/{app_id}")
    assert delete_resp.status_code == 204
    assert client.get(f"/api/apps/{app_id}").status_code == 404
