"""Testes da aplicação-alvo de demonstração (demo-app) nos modos vulnerable e hardened (P4)."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

import pytest
from fastapi.testclient import TestClient

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scanner import run_checks  # noqa: E402

DEMO_APP_PATH = REPO_ROOT / "demo-app" / "app.py"


def _load_demo_module() -> ModuleType:
    spec = importlib.util.spec_from_file_location("demo_app_module", DEMO_APP_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


demo_module = _load_demo_module()


class TestDemoAppFactory:
    """Validação da fábrica create_app(mode)."""

    def test_invalid_mode_raises_value_error(self) -> None:
        with pytest.raises(ValueError, match="Modo inválido"):
            demo_module.create_app("inexistente")


class TestVulnerableMode:
    """Valida a postura propositalmente fraca do modo vulnerable."""

    def test_home_exposes_weak_headers_banner_and_cookie(self) -> None:
        app = demo_module.create_app("vulnerable")
        with TestClient(app) as client:
            response = client.get("/")

        assert response.status_code == 200
        assert "VULNERÁVEL" in response.text
        assert "content-security-policy" not in response.headers
        assert "x-frame-options" not in response.headers
        assert "strict-transport-security" not in response.headers
        assert "x-content-type-options" not in response.headers
        assert "referrer-policy" not in response.headers
        assert "DemoApp/" in response.headers.get("server", "")
        assert "FastAPI-Demo/" in response.headers.get("x-powered-by", "")

        cookies = response.headers.get_list("set-cookie")
        assert len(cookies) == 1
        assert "demo_session=" in cookies[0]
        assert "httponly" not in cookies[0].lower()
        assert "secure" not in cookies[0].lower()
        assert "samesite" not in cookies[0].lower()

    def test_health_and_docs_accessible_in_vulnerable_mode(self) -> None:
        app = demo_module.create_app("vulnerable")
        with TestClient(app) as client:
            health = client.get("/health")
            docs = client.get("/docs")
            redoc = client.get("/redoc")
            openapi = client.get("/openapi.json")
            admin = client.get("/admin")

        assert health.status_code == 200
        assert health.json()["mode"] == "vulnerable"
        assert docs.status_code == 200
        assert redoc.status_code == 200
        assert openapi.status_code == 200
        assert admin.status_code == 200
        assert "Painel Administrativo" in admin.text

    def test_exposed_sensitive_files_and_error_leakage_in_vulnerable_mode(self) -> None:
        app = demo_module.create_app("vulnerable")
        with TestClient(app) as client:
            git_head = client.get("/.git/HEAD")
            env_file = client.get("/.env")
            not_found = client.get("/rota-inexistente-demo")

        assert git_head.status_code == 200
        assert "ref: refs/heads/main" in git_head.text
        assert env_file.status_code == 200
        assert "APP_ENV=demo-vulnerable" in env_file.text
        assert not_found.status_code == 404
        assert "Traceback (most recent call last):" in not_found.text
        assert "sqlite3.OperationalError" in not_found.text

    def test_login_issues_insecure_cookie_and_validates_empty_username(self) -> None:
        app = demo_module.create_app("vulnerable")
        with TestClient(app) as client:
            empty_resp = client.post("/login", data={"username": "   "})
            ok_resp = client.post("/login", data={"username": "estudante"})

        assert empty_resp.status_code == 400
        assert ok_resp.status_code == 200
        assert "estudante" in ok_resp.text
        cookies = ok_resp.headers.get_list("set-cookie")
        assert len(cookies) == 1
        assert "httponly" not in cookies[0].lower()


class TestHardenedMode:
    """Valida todos os controles defensivos aplicados no modo hardened."""

    def test_home_sends_all_security_headers_and_hardened_cookie(self) -> None:
        app = demo_module.create_app("hardened")
        with TestClient(app) as client:
            response = client.get("/")

        assert response.status_code == 200
        assert "ENDURECIDO" in response.text
        assert response.headers["x-frame-options"] == "DENY"
        assert response.headers["x-content-type-options"] == "nosniff"
        assert response.headers["referrer-policy"] == "strict-origin-when-cross-origin"
        assert "max-age=31536000" in response.headers["strict-transport-security"]
        assert "default-src 'self'" in response.headers["content-security-policy"]
        assert (
            response.headers["permissions-policy"]
            == "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
        )
        assert response.headers["cache-control"] == "no-store"
        assert "server" not in response.headers
        assert "x-powered-by" not in response.headers

        cookies = response.headers.get_list("set-cookie")
        assert len(cookies) == 1
        cookie_lower = cookies[0].lower()
        assert "httponly" in cookie_lower
        assert "secure" in cookie_lower
        assert "samesite=strict" in cookie_lower

    def test_docs_disabled_and_static_css_served_in_hardened_mode(self) -> None:
        app = demo_module.create_app("hardened")
        with TestClient(app) as client:
            assert client.get("/docs").status_code == 404
            assert client.get("/redoc").status_code == 404
            assert client.get("/openapi.json").status_code == 404
            assert client.get("/admin").status_code == 404
            assert client.get("/.git/HEAD").status_code == 404
            assert client.get("/.env").status_code == 404
            not_found = client.get("/rota-inexistente-demo")
            css = client.get("/static/style.css")

        assert not_found.status_code == 404
        assert not_found.json() == {"detail": "Recurso não encontrado."}
        assert "Traceback" not in not_found.text
        assert "sqlite3" not in not_found.text
        assert css.status_code == 200
        assert "text/css" in css.headers.get("content-type", "")

    def test_login_escapes_html_and_sets_secure_cookie(self) -> None:
        app = demo_module.create_app("hardened")
        payload = "<script>alert(1)</script>"
        with TestClient(app) as client:
            response = client.post("/login", data={"username": payload})

        assert response.status_code == 200
        assert payload not in response.text
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in response.text

        cookies = response.headers.get_list("set-cookie")
        assert len(cookies) == 1
        cookie_lower = cookies[0].lower()
        assert "httponly" in cookie_lower
        assert "secure" in cookie_lower
        assert "samesite=strict" in cookie_lower


class TestScannerAgainstDemoApp:
    """Integração direta do scanner passivo com demo-app (antes e depois do hardening)."""

    def test_scanner_detects_all_failures_on_vulnerable_demo_app(self) -> None:
        app = demo_module.create_app("vulnerable")
        with TestClient(app, base_url="http://127.0.0.1:8001") as client:
            results = run_checks("http://127.0.0.1:8001/", app_id=1, client=client)

        assert len(results) == 11
        by_id = {item["item_id"]: item for item in results}
        for item_id in (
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
        ):
            assert by_id[item_id]["resposta"] == "falha"

    def test_scanner_confirms_hardening_on_hardened_demo_app(self) -> None:
        app = demo_module.create_app("hardened")

        # Sobre HTTP local: 10/11 controles corrigidos, restando apenas transporte HTTPS (DATA-01)
        with TestClient(app, base_url="http://127.0.0.1:8001") as client:
            http_results = run_checks("http://127.0.0.1:8001/", app_id=1, client=client)

        assert len(http_results) == 11
        http_by_id = {item["item_id"]: item for item in http_results}
        for item_id in (
            "HDR-01",
            "HDR-02",
            "HDR-03",
            "HDR-04",
            "HDR-05",
            "AUTH-03",
            "NET-01",
            "EXP-01",
            "EXP-02",
            "ERR-01",
        ):
            assert http_by_id[item_id]["resposta"] == "ok"
        assert http_by_id["DATA-01"]["resposta"] == "falha"

        # Sobre HTTPS (ex.: atrás de proxy TLS): 11/11 controles aprovados
        with TestClient(app, base_url="https://demo.local") as https_client:
            https_results = run_checks("https://demo.local/", app_id=1, client=https_client)

        assert len(https_results) == 11
        https_by_id = {item["item_id"]: item for item in https_results}
        for item_id in (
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
        ):
            assert https_by_id[item_id]["resposta"] == "ok"
