"""Testes de integração de ponta a ponta do módulo engine (P2 - Fase 2).

Valida compatibilidade de formato e fluxo completo entre:
- engine/ (P2) <-> contracts/*.json
- engine/ (P2) <-> backend/schemas.py e API FastAPI + SQLite (P1)
- scanner/ + demo-app/ (P4) -> engine.evaluate() (P2) -> API (P1)
- engine/ (P2) <-> regras de renderização de recomendações e evidências do frontend/ (P3)
"""

from __future__ import annotations

from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
from pathlib import Path
import threading
from types import ModuleType

import pytest
from fastapi.testclient import TestClient

from backend.main import app as backend_app
from backend.schemas import AnswerIn, ChecklistItemOut, FindingCreate, FindingOut
from engine import evaluate, load_checklist
from scanner import run_checks

REPO_ROOT = Path(__file__).resolve().parents[2]
CONTRACTS_DIR = REPO_ROOT / "contracts"
DEMO_APP_PATH = REPO_ROOT / "demo-app" / "app.py"


def _load_demo_module() -> ModuleType:
    spec = importlib.util.spec_from_file_location("demo_app_e2e_engine", DEMO_APP_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _parse_numbered_steps_like_frontend(text: str) -> list[str] | None:
    """Reproduz exatamente parseNumberedSteps() de frontend/js/app.js."""
    clean = text.strip()
    if not clean.startswith("1. "):
        return None

    steps: list[str] = []
    cursor = 3
    step_number = 2
    while True:
        token = f" {step_number}. "
        next_idx = clean.find(token, cursor)
        if next_idx == -1:
            steps.append(clean[cursor:].strip())
            break
        steps.append(clean[cursor:next_idx].strip())
        cursor = next_idx + len(token)
        step_number += 1

    return steps if len(steps) >= 2 else None


@pytest.fixture()
def api_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    """Cria cliente FastAPI com banco SQLite isolado para testes de ponta a ponta."""
    db_file = tmp_path / "e2e_engine.db"
    monkeypatch.setenv("APPHARDENER_DB_PATH", str(db_file))
    with TestClient(backend_app) as client:
        yield client


@pytest.fixture()
def toggleable_local_target() -> Iterator[tuple[str, dict[str, bool]]]:
    """Servidor HTTP local em 127.0.0.1 alternando entre postura vulnerável e endurecida."""
    state = {"hardened": False}

    class LocalTargetHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if state["hardened"]:
                if path == "/":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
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
                    self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
                    self.send_header(
                        "Permissions-Policy",
                        "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
                    )
                    self.send_header(
                        "Set-Cookie",
                        "session_id=tok; Path=/; HttpOnly; Secure; SameSite=Strict",
                    )
                    self.end_headers()
                    self.wfile.write(b"<html><body>Alvo E2E</body></html>")
                    return

                self.send_response(404)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.end_headers()
                self.wfile.write(b'{"detail": "Not found"}')
                return

            if path == "/":
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("X-Powered-By", "DemoStack/1.0")
                self.send_header("Set-Cookie", "session_id=weak; Path=/")
                self.end_headers()
                self.wfile.write(b"<html><body>Alvo E2E</body></html>")
                return

            if path == "/.git/HEAD":
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.end_headers()
                self.wfile.write(b"ref: refs/heads/main\n")
                return

            if path == "/.env":
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.end_headers()
                self.wfile.write(
                    b"APP_NAME=EngineE2EDemo\nAPP_ENV=demo-vulnerable\nAPP_DEBUG=true\n"
                )
                return

            if path == "/admin":
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(
                    b"<html><body><h1>Painel Administrativo</h1>"
                    b"<p>Gerenciar usuarios</p></body></html>"
                )
                return

            if path == "/docs":
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(
                    b"<html><body><div id='swagger-ui'>Swagger UI</div></body></html>"
                )
                return

            self.send_response(404)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.end_headers()
            self.wfile.write(
                b'Traceback (most recent call last):\n'
                b'  File "e2e_target.py", line 14, in handle\n'
                b'sqlite3.OperationalError: simulated debug error\n'
            )

        def send_header(self, keyword: str, value: str) -> None:
            if state["hardened"] and keyword.lower() == "server":
                return
            super().send_header(keyword, value)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), LocalTargetHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}", state
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


class TestCrossModuleSchemaAndFormatCompatibility:
    """Valida compatibilidade estrita do formato do engine com backend, frontend e contracts."""

    def test_all_checklist_items_and_generated_findings_validate_against_backend_schemas(
        self,
    ) -> None:
        items = load_checklist()
        assert len(items) >= 20

        # Todos os itens devem passar em ChecklistItemOut (P1)
        for item in items:
            validated_item = ChecklistItemOut.model_validate(item)
            assert validated_item.id == item["id"]

        # Simula falha em todos os itens e valida tanto AnswerIn quanto FindingCreate / FindingOut
        simulated_answers = [
            {
                "app_id": 1,
                "item_id": item["id"],
                "resposta": "falha",
                "origem": "manual",
                "evidencia": f"Evidência observada para {item['id']}.",
            }
            for item in items
        ]
        for answer in simulated_answers:
            AnswerIn.model_validate(answer)

        findings = evaluate(simulated_answers)
        assert len(findings) == len(items)

        for finding in findings:
            FindingCreate.model_validate(finding)
            FindingOut.model_validate(finding)

    def test_all_recommendations_and_evidence_match_frontend_rendering_rules(self) -> None:
        items = load_checklist()
        for item in items:
            steps = _parse_numbered_steps_like_frontend(item["recomendacao"])
            assert steps is not None, (
                f"Recomendação de {item['id']} não segue formato numerado '1. ... 2. ...' "
                "esperado por frontend/js/app.js."
            )
            assert all(len(step) >= 15 for step in steps), (
                f"Recomendação de {item['id']} possui passo excessivamente curto: {steps}"
            )

        # Evidência enviada com prefixo redundante não deve gerar 'Evidência: Evidência:'
        findings = evaluate(
            [
                {
                    "app_id": 1,
                    "item_id": "HDR-01",
                    "resposta": "falha",
                    "origem": "scanner",
                    "evidencia": "Evidência: Header CSP ausente\nna resposta.",
                }
            ]
        )
        assert findings[0]["descricao"].count("Evidência:") == 1
        assert "Header CSP ausente na resposta." in findings[0]["descricao"]


class TestScannerDemoAppToEngineIntegration:
    """Valida a cadeia scanner (P4) + demo-app (P4) -> engine.evaluate() (P2)."""

    def test_vulnerable_and_hardened_demo_app_results_evaluate_cleanly(self) -> None:
        demo_module = _load_demo_module()

        vulnerable_app = demo_module.create_app("vulnerable")
        with TestClient(vulnerable_app, base_url="http://127.0.0.1:8001") as demo_client:
            vuln_answers = run_checks("http://127.0.0.1:8001/", app_id=1, client=demo_client)

        vuln_findings = evaluate(vuln_answers)
        assert len(vuln_findings) == 11
        assert {f["item_id"] for f in vuln_findings} == {
            "HDR-01",
            "HDR-02",
            "HDR-03",
            "HDR-04",
            "HDR-05",
            "AUTH-03",
            "NET-01",
            "DATA-01",
            "EXP-01",
            "EXP-02",
            "ERR-01",
        }
        # Os três itens de maior urgência (EXP-01, AUTH-03 e DATA-01 -> P1) vêm primeiro
        assert [f["prioridade"] for f in vuln_findings[:3]] == [1, 1, 1]
        assert [f["item_id"] for f in vuln_findings[:3]] == ["EXP-01", "AUTH-03", "DATA-01"]

        hardened_app = demo_module.create_app("hardened")
        with TestClient(hardened_app, base_url="http://127.0.0.1:8001") as demo_client:
            http_answers = run_checks("http://127.0.0.1:8001/", app_id=1, client=demo_client)
        http_findings = evaluate(http_answers)
        assert [f["item_id"] for f in http_findings] == ["DATA-01"]

        with TestClient(hardened_app, base_url="https://demo.local") as https_client:
            https_answers = run_checks("https://demo.local/", app_id=1, client=https_client)
        assert evaluate(https_answers) == []


class TestFullEndToEndApiFlow:
    """Fluxo completo M2: app -> checklist -> scanner -> answers -> findings -> summary -> hardening."""

    def test_complete_diagnosis_hardening_and_regression_lifecycle(
        self,
        api_client: TestClient,
        toggleable_local_target: tuple[str, dict[str, bool]],
    ) -> None:
        target_url, target_state = toggleable_local_target

        # 1. Cadastrar aplicação
        created_app = api_client.post(
            "/api/apps",
            json={
                "nome": "Portal E2E Engine",
                "url": target_url,
                "stack": "Python / FastAPI / SQLite",
                "descricao": "Validação de ponta a ponta do motor P2 na Fase 2.",
            },
        )
        assert created_app.status_code == 201
        app_id = created_app.json()["id"]

        # 2. Consultar checklist completo e filtrar por categoria via API
        checklist_resp = api_client.get("/api/checklist")
        assert checklist_resp.status_code == 200
        checklist_items = checklist_resp.json()
        assert checklist_items == load_checklist()

        auth_only = api_client.get("/api/checklist", params={"categoria": "Autenticação"}).json()
        assert len(auth_only) >= 3
        assert all(item["categoria"] == "Autenticação" for item in auth_only)

        # 3. Executar scanner passivo e combinar com respostas manuais (incluindo aliases)
        scan_answers = api_client.post(f"/api/apps/{app_id}/scan").json()
        assert len(scan_answers) == 11

        combined_answers = [
            *scan_answers,
            {
                "app_id": app_id,
                "item_id": "SEC-01",
                "resposta": "falha",
                "origem": "manual",
                "evidencia": "SECRET_KEY hardcoded em app.py.",
            },
            {
                "app_id": app_id,
                "item_id": "AUTH-01",
                "resposta": "ok",
                "origem": "manual",
                "evidencia": "Argon2id ativo.",
            },
            {
                "app_id": app_id,
                "item_id": "ERR-02",
                "resposta": "não se aplica",
                "origem": "manual",
                "evidencia": "Sem tela pública de recuperação de senha.",
            },
        ]
        put_resp = api_client.put(f"/api/apps/{app_id}/answers", json=combined_answers)
        assert put_resp.status_code == 200

        # 4. Verificar achados gerados e ordenação (EXP-01 scanner e SEC-01 manual, ambos crítica/P1)
        findings = api_client.get(f"/api/apps/{app_id}/findings").json()
        assert len(findings) == 12
        assert findings[0]["item_id"] == "EXP-01"
        assert findings[0]["severidade"] == "critica"
        assert findings[0]["prioridade"] == 1
        assert findings[1]["item_id"] == "SEC-01"
        assert findings[1]["severidade"] == "critica"
        assert findings[1]["prioridade"] == 1

        # Filtrar achados por categoria usando o mapeamento real de engine/
        sec_findings = api_client.get(
            f"/api/apps/{app_id}/findings",
            params={"categoria": "Credenciais e Segredos"},
        ).json()
        assert [f["item_id"] for f in sec_findings] == ["SEC-01"]

        # 5. Validar resumo consolidado antes do hardening
        summary_before = api_client.get(f"/api/apps/{app_id}/summary").json()
        assert "Geral" not in summary_before["por_categoria"]
        # 13 avaliados (12 falhas + 1 ok; ERR-02 nao_se_aplica excluído) -> 7.7%
        assert summary_before["total_itens_avaliados"] == 13
        assert summary_before["total_achados"] == 12
        assert summary_before["percentual_atendido"] == 7.7
        assert summary_before["por_severidade"]["critica"] == 2

        # 6. Simular hardening do alvo + correção manual de SEC-01
        target_state["hardened"] = True
        scan_after = api_client.post(
            f"/api/apps/{app_id}/scan",
            params={"persist": "true"},
        )
        assert scan_after.status_code == 200

        api_client.put(
            f"/api/apps/{app_id}/answers",
            json=[
                {
                    "app_id": app_id,
                    "item_id": "SEC-01",
                    "resposta": "ok",
                    "origem": "manual",
                    "evidencia": "Segredo migrado para variável de ambiente.",
                }
            ],
        )

        summary_after = api_client.get(f"/api/apps/{app_id}/summary").json()
        # 12 ok (10 do scanner + AUTH-01 + SEC-01) de 13 avaliados -> 92.3%
        assert summary_after["percentual_atendido"] == 92.3
        assert summary_after["por_status"] == {
            "aberto": 1,
            "em_correcao": 0,
            "corrigido": 11,
        }

        # 7. Validar novos itens da Fase 3 cobrindo todas as 4 prioridades (P1..P4) na API real
        phase3_answers = [
            {
                "app_id": app_id,
                "item_id": "VAL-04",
                "resposta": "falha",
                "origem": "manual",
                "evidencia": "Chamada subprocess com shell=True em rota de exportação.",
            },
            {
                "app_id": app_id,
                "item_id": "VAL-06",
                "resposta": "falha",
                "origem": "manual",
                "evidencia": "Webhook sem allowlist de destino (risco SSRF).",
            },
            {
                "app_id": app_id,
                "item_id": "ERR-03",
                "resposta": "falha",
                "origem": "manual",
                "evidencia": "Falhas 401/403 não registradas em log estruturado.",
            },
            {
                "app_id": app_id,
                "item_id": "HDR-06",
                "resposta": "falha",
                "origem": "manual",
                "evidencia": "Header Permissions-Policy ausente.",
            },
        ]
        p3_resp = api_client.put(f"/api/apps/{app_id}/answers", json=phase3_answers)
        assert p3_resp.status_code == 200

        all_findings = api_client.get(f"/api/apps/{app_id}/findings").json()
        by_item_id = {f["item_id"]: f for f in all_findings}
        assert by_item_id["VAL-04"]["prioridade"] == 1
        assert by_item_id["VAL-06"]["prioridade"] == 2
        assert by_item_id["ERR-03"]["prioridade"] == 3
        assert by_item_id["HDR-06"]["prioridade"] == 4

        # 8. Validar conformidade exata com fixtures de contracts/
        contract_answers = json.loads(
            (CONTRACTS_DIR / "answers.json").read_text(encoding="utf-8")
        )
        contract_findings = json.loads(
            (CONTRACTS_DIR / "findings.json").read_text(encoding="utf-8")
        )
        evaluated = evaluate(contract_answers)
        assert [f["item_id"] for f in evaluated] == [f["item_id"] for f in contract_findings]
        assert [f["prioridade"] for f in evaluated] == [f["prioridade"] for f in contract_findings]
