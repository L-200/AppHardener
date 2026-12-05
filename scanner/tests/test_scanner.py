"""Testes unitários, de borda, de contrato e de integração do módulo scanner (P4 - Fase 1)."""

from __future__ import annotations

import json
import re
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import httpx
import pytest

from backend.schemas import AnswerIn
from scanner import (
    CONTRACT_ANSWER_FIELDS,
    ETHICAL_USE_NOTICE,
    ScannerRequestError,
    parse_set_cookie,
    run_checks,
    validate_target_url,
)
from scanner.cli import main as cli_main

REPO_ROOT = Path(__file__).resolve().parents[2]
CONTRACTS_DIR = REPO_ROOT / "contracts"
CHECKLIST_YAML_PATH = REPO_ROOT / "engine" / "checklist.yaml"

EXPECTED_ITEM_IDS = {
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
VALID_ANSWER_VALUES = {"ok", "falha", "nao_se_aplica", "nao_verificado"}


def _make_mock_client(handler: Any) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=False)


def _results_by_id(results: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    return {item["item_id"]: item for item in results}


class TestUrlValidation:
    """Validação rigorosa da URL alvo aceita pelo scanner passivo."""

    @pytest.mark.parametrize(
        "url",
        [
            "http://127.0.0.1:8001",
            "https://example.com",
            "https://app.local:8443/login?next=/home",
            "  http://localhost:8000/  ",
        ],
    )
    def test_accepts_valid_http_and_https_urls(self, url: str) -> None:
        normalized = validate_target_url(url)
        assert normalized == url.strip()

    @pytest.mark.parametrize(
        "bad_url",
        [
            "",
            "   ",
            "localhost:8001",
            "ftp://example.com",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "http://",
            "http://127.0.0.1:999999",
            "http://example.com/path with space",
            "http://example.com/\r\nX-Injected: 1",
        ],
    )
    def test_rejects_invalid_or_disallowed_urls(self, bad_url: str) -> None:
        with pytest.raises(ValueError):
            validate_target_url(bad_url)

    def test_rejects_non_string_url(self) -> None:
        with pytest.raises(ValueError):
            validate_target_url(12345)  # type: ignore[arg-type]


class TestContractCompliance:
    """Garante conformidade estrita com contracts/answers.json, backend e engine."""

    def test_output_matches_contract_and_pydantic_schema(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, text="ok")

        with _make_mock_client(handler) as client:
            results = run_checks("http://127.0.0.1:8001", app_id=1, client=client)

        assert len(results) == len(EXPECTED_ITEM_IDS)
        assert {item["item_id"] for item in results} == EXPECTED_ITEM_IDS

        # Valida contra a estrutura de contracts/answers.json
        fixture_answers = json.loads((CONTRACTS_DIR / "answers.json").read_text(encoding="utf-8"))
        fixture_keys = tuple(fixture_answers[0].keys())

        for item in results:
            assert tuple(item.keys()) == CONTRACT_ANSWER_FIELDS
            assert tuple(item.keys()) == fixture_keys
            assert item["app_id"] == 1
            assert item["origem"] == "scanner"
            assert item["resposta"] in VALID_ANSWER_VALUES
            assert isinstance(item["evidencia"], str) and 0 < len(item["evidencia"]) <= 2000

            # Validação direta no schema Pydantic do módulo backend (P1)
            validated = AnswerIn.model_validate(item)
            assert validated.item_id == item["item_id"]
            assert validated.origem == "scanner"

        # Serialização direta em JSON sem erros
        assert isinstance(json.dumps(results, ensure_ascii=False), str)

    def test_all_scanner_item_ids_exist_in_engine_checklist(self) -> None:
        yaml_text = CHECKLIST_YAML_PATH.read_text(encoding="utf-8")
        checklist_ids = set(re.findall(r"^\s*-\s+id:\s+([A-Z0-9-]+)\s*$", yaml_text, re.MULTILINE))
        assert EXPECTED_ITEM_IDS.issubset(checklist_ids)

    def test_default_app_id_is_none(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, text="ok")

        with _make_mock_client(handler) as client:
            results = run_checks("https://app.local/", client=client)

        assert all(item["app_id"] is None for item in results)


class TestHeaderChecks:
    """Testes das verificações passivas de headers de segurança (HDR-01 a HDR-05)."""

    def test_all_headers_missing_report_failure(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, text="hello")

        with _make_mock_client(handler) as client:
            by_id = _results_by_id(run_checks("https://app.local/", client=client))

        for item_id in ("HDR-01", "HDR-02", "HDR-03", "HDR-04", "HDR-05"):
            assert by_id[item_id]["resposta"] == "falha"
            assert "ausente" in by_id[item_id]["evidencia"].lower()

    def test_all_headers_hardened_report_ok(self) -> None:
        secure_headers = {
            "Content-Security-Policy": "default-src 'self'; script-src 'self'; object-src 'none'",
            "X-Frame-Options": "DENY",
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "strict-origin-when-cross-origin",
        }

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, headers=secure_headers, text="ok")

        with _make_mock_client(handler) as client:
            by_id = _results_by_id(run_checks("https://app.local/", client=client))

        for item_id in ("HDR-01", "HDR-02", "HDR-03", "HDR-04", "HDR-05"):
            assert by_id[item_id]["resposta"] == "ok"

    @pytest.mark.parametrize(
        "csp_value",
        [
            "default-src *",
            "default-src 'self'; script-src 'self' 'unsafe-inline'",
            "default-src 'self'; script-src 'unsafe-eval'",
            "default-src 'self' 'unsafe-inline'",
        ],
    )
    def test_permissive_csp_reports_failure(self, csp_value: str) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, headers={"Content-Security-Policy": csp_value})

        with _make_mock_client(handler) as client:
            by_id = _results_by_id(run_checks("https://app.local/", client=client))

        assert by_id["HDR-01"]["resposta"] == "falha"
        assert "permissivo" in by_id["HDR-01"]["evidencia"].lower()

    def test_x_frame_options_sameorigin_and_invalid(self) -> None:
        def handler_ok(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, headers={"X-Frame-Options": "sameorigin"})

        def handler_bad(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, headers={"X-Frame-Options": "ALLOW-FROM https://evil.test"})

        with _make_mock_client(handler_ok) as client:
            assert _results_by_id(run_checks("https://app.local/", client=client))["HDR-02"]["resposta"] == "ok"

        with _make_mock_client(handler_bad) as client:
            assert _results_by_id(run_checks("https://app.local/", client=client))["HDR-02"]["resposta"] == "falha"

    @pytest.mark.parametrize("hsts_value", ["max-age=0", "includeSubDomains", "max-age=abc"])
    def test_invalid_hsts_reports_failure(self, hsts_value: str) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, headers={"Strict-Transport-Security": hsts_value})

        with _make_mock_client(handler) as client:
            by_id = _results_by_id(run_checks("https://app.local/", client=client))

        assert by_id["HDR-03"]["resposta"] == "falha"

    def test_x_content_type_options_wrong_value_reports_failure(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, headers={"X-Content-Type-Options": "allow"})

        with _make_mock_client(handler) as client:
            by_id = _results_by_id(run_checks("https://app.local/", client=client))

        assert by_id["HDR-04"]["resposta"] == "falha"

    @pytest.mark.parametrize(
        ("policy", "expected"),
        [
            ("no-referrer", "ok"),
            ("same-origin", "ok"),
            ("strict-origin", "ok"),
            ("strict-origin-when-cross-origin", "ok"),
            ("unsafe-url, no-referrer", "ok"),
            ("unsafe-url", "falha"),
            ("no-referrer-when-downgrade", "falha"),
            ("no-referrer, unsafe-url", "falha"),
        ],
    )
    def test_referrer_policy_variants(self, policy: str, expected: str) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, headers={"Referrer-Policy": policy})

        with _make_mock_client(handler) as client:
            by_id = _results_by_id(run_checks("https://app.local/", client=client))

        assert by_id["HDR-05"]["resposta"] == expected


class TestCookieChecks:
    """Testes de análise de flags de cookies em Set-Cookie (AUTH-03)."""

    def test_no_cookies_returns_nao_verificado(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, text="sem cookie")

        with _make_mock_client(handler) as client:
            by_id = _results_by_id(run_checks("https://app.local/", client=client))

        assert by_id["AUTH-03"]["resposta"] == "nao_verificado"

    def test_cookie_missing_all_flags_reports_failure(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, headers=[("Set-Cookie", "sessionid=abc123; Path=/")])

        with _make_mock_client(handler) as client:
            by_id = _results_by_id(run_checks("https://app.local/", client=client))

        assert by_id["AUTH-03"]["resposta"] == "falha"
        evidence = by_id["AUTH-03"]["evidencia"]
        assert "sessionid" in evidence
        assert "HttpOnly" in evidence
        assert "Secure" in evidence
        assert "SameSite" in evidence

    def test_cookie_with_samesite_none_reports_failure(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                headers=[("Set-Cookie", "sid=xyz; Path=/; HttpOnly; Secure; SameSite=None")],
            )

        with _make_mock_client(handler) as client:
            by_id = _results_by_id(run_checks("https://app.local/", client=client))

        assert by_id["AUTH-03"]["resposta"] == "falha"
        assert "SameSite" in by_id["AUTH-03"]["evidencia"]

    def test_multiple_cookies_all_secure_report_ok(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                headers=[
                    ("Set-Cookie", "sid=abc; Path=/; HttpOnly; Secure; SameSite=Strict"),
                    ("Set-Cookie", "prefs=1; Path=/; HttpOnly; Secure; SameSite=Lax"),
                ],
            )

        with _make_mock_client(handler) as client:
            by_id = _results_by_id(run_checks("https://app.local/", client=client))

        assert by_id["AUTH-03"]["resposta"] == "ok"
        assert "sid" in by_id["AUTH-03"]["evidencia"]
        assert "prefs" in by_id["AUTH-03"]["evidencia"]

    def test_multiple_cookies_one_weak_reports_failure(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                headers=[
                    ("Set-Cookie", "sid=abc; Path=/; HttpOnly; Secure; SameSite=Strict"),
                    ("Set-Cookie", "legacy=1; Path=/; HttpOnly; SameSite=Lax"),
                ],
            )

        with _make_mock_client(handler) as client:
            by_id = _results_by_id(run_checks("https://app.local/", client=client))

        assert by_id["AUTH-03"]["resposta"] == "falha"
        assert "legacy" in by_id["AUTH-03"]["evidencia"]
        assert "Secure" in by_id["AUTH-03"]["evidencia"]

    def test_parse_set_cookie_handles_expires_comma_and_case(self) -> None:
        parsed = parse_set_cookie(
            "SID=val; Expires=Wed, 21 Oct 2026 07:28:00 GMT; httponly; SECURE; samesite=Lax"
        )
        assert parsed.name == "SID"
        assert parsed.http_only is True
        assert parsed.secure is True
        assert parsed.same_site == "Lax"


class TestServerBannerAndHttpsChecks:
    """Testes de banner do servidor (NET-01) e HTTPS/redirecionamento (DATA-01)."""

    @pytest.mark.parametrize(
        "headers",
        [
            {"Server": "nginx/1.24.0"},
            {"Server": "uvicorn"},
            {"X-Powered-By": "Express"},
            {"Server": "DemoApp/1.0 Python/3.12", "X-Powered-By": "FastAPI-Demo/0.1"},
        ],
    )
    def test_exposed_server_banner_reports_failure(self, headers: dict[str, str]) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, headers=headers)

        with _make_mock_client(handler) as client:
            by_id = _results_by_id(run_checks("https://app.local/", client=client))

        assert by_id["NET-01"]["resposta"] == "falha"

    def test_suppressed_server_banner_reports_ok(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, text="clean")

        with _make_mock_client(handler) as client:
            by_id = _results_by_id(run_checks("https://app.local/", client=client))

        assert by_id["NET-01"]["resposta"] == "ok"

    def test_http_without_redirect_reports_data01_failure(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, text="plain http")

        with _make_mock_client(handler) as client:
            by_id = _results_by_id(run_checks("http://app.local/", client=client))

        assert by_id["DATA-01"]["resposta"] == "falha"

    def test_http_redirecting_to_https_reports_data01_ok_and_checks_final_headers(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.scheme == "http":
                return httpx.Response(
                    301,
                    headers={
                        "Location": "https://app.local/",
                        "Set-Cookie": "edge_cookie=1; Path=/; HttpOnly; Secure; SameSite=Lax",
                    },
                )
            return httpx.Response(
                200,
                headers={
                    "Content-Security-Policy": "default-src 'self'",
                    "X-Frame-Options": "DENY",
                    "Strict-Transport-Security": "max-age=31536000",
                    "X-Content-Type-Options": "nosniff",
                    "Referrer-Policy": "no-referrer",
                },
            )

        with _make_mock_client(handler) as client:
            by_id = _results_by_id(run_checks("http://app.local/", client=client))

        assert by_id["DATA-01"]["resposta"] == "ok"
        assert "301" in by_id["DATA-01"]["evidencia"]
        assert by_id["HDR-01"]["resposta"] == "ok"
        assert by_id["AUTH-03"]["resposta"] == "ok"

    def test_redirect_loop_raises_scanner_request_error(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(302, headers={"Location": "http://app.local/loop"})

        with _make_mock_client(handler) as client:
            with pytest.raises(ScannerRequestError, match="Limite máximo"):
                run_checks("http://app.local/loop", max_redirects=2, client=client)

    def test_redirect_to_disallowed_scheme_raises_scanner_request_error(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(302, headers={"Location": "file:///etc/passwd"})

        with _make_mock_client(handler) as client:
            with pytest.raises(ScannerRequestError, match="não permitida"):
                run_checks("http://app.local/", client=client)

    def test_network_error_raises_scanner_request_error(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("connection refused", request=request)

        with _make_mock_client(handler) as client:
            with pytest.raises(ScannerRequestError):
                run_checks("http://127.0.0.1:59999/", client=client)


class TestLiveLocalHttpServerAndCli:
    """Teste real sobre HTTP local em 127.0.0.1 e validação da CLI."""

    def test_live_local_server_and_cli_execution(self, capsys: pytest.CaptureFixture[str]) -> None:
        class LocalHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Security-Policy", "default-src 'self'")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header("Set-Cookie", "local_sid=abc; Path=/")
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

        server = HTTPServer(("127.0.0.1", 0), LocalHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        try:
            exit_code = cli_main([f"http://127.0.0.1:{port}", "--app-id", "7"])
        finally:
            server.shutdown()
            server.server_close()

        captured = capsys.readouterr()
        assert exit_code == 0
        assert ETHICAL_USE_NOTICE in captured.err

        parsed = json.loads(captured.out)
        assert len(parsed) == 11
        by_id = _results_by_id(parsed)
        assert by_id["HDR-01"]["resposta"] == "ok"
        assert by_id["HDR-02"]["resposta"] == "ok"
        assert by_id["HDR-03"]["resposta"] == "falha"
        assert by_id["HDR-04"]["resposta"] == "ok"
        assert by_id["HDR-05"]["resposta"] == "ok"
        assert by_id["AUTH-03"]["resposta"] == "falha"
        assert by_id["DATA-01"]["resposta"] == "falha"
        assert by_id["EXP-01"]["resposta"] == "ok"
        assert by_id["EXP-02"]["resposta"] == "ok"
        assert by_id["ERR-01"]["resposta"] == "ok"
        assert all(item["app_id"] == 7 for item in parsed)

    def test_cli_returns_nonzero_on_invalid_url(self, capsys: pytest.CaptureFixture[str]) -> None:
        exit_code = cli_main(["ftp://invalido.local"])
        captured = capsys.readouterr()
        assert exit_code == 1
        assert ETHICAL_USE_NOTICE in captured.err
        assert "Erro" in captured.err


class TestExposedPathsChecks:
    """Testes de exposição de arquivos sensíveis (EXP-01) e proteção contra falso positivo."""

    @pytest.mark.parametrize(
        ("path", "body", "content_type"),
        [
            ("/.git/HEAD", "ref: refs/heads/main\n", "text/plain"),
            ("/.git/HEAD", "0123456789abcdef0123456789abcdef01234567\n", "text/plain"),
            ("/.env", "APP_ENV=local\nAPP_DEBUG=true\n", "text/plain"),
            ("/backup.sql", "CREATE TABLE users (id INTEGER PRIMARY KEY);\n", "application/sql"),
            ("/database.db", "SQLite format 3\x00binary-header", "application/octet-stream"),
        ],
    )
    def test_sensitive_path_with_real_signature_reports_failure(
        self,
        path: str,
        body: str,
        content_type: str,
    ) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == path:
                return httpx.Response(200, headers={"Content-Type": content_type}, text=body)
            return httpx.Response(404, text="Not Found")

        with _make_mock_client(handler) as client:
            by_id = _results_by_id(run_checks("https://app.local/", client=client))

        assert by_id["EXP-01"]["resposta"] == "falha"
        assert path in by_id["EXP-01"]["evidencia"]

    def test_all_sensitive_paths_404_report_ok(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/":
                return httpx.Response(200, text="<html><body>Home</body></html>")
            return httpx.Response(404, text="Not Found")

        with _make_mock_client(handler) as client:
            by_id = _results_by_id(run_checks("https://app.local/", client=client))

        assert by_id["EXP-01"]["resposta"] == "ok"

    def test_spa_catch_all_200_html_does_not_false_positive_exp01(self) -> None:
        spa_html = "<!DOCTYPE html><html><body><div id='root'>SPA Shell</div></body></html>"

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, headers={"Content-Type": "text/html"}, text=spa_html)

        with _make_mock_client(handler) as client:
            by_id = _results_by_id(run_checks("https://app.local/", client=client))

        assert by_id["EXP-01"]["resposta"] == "ok"

    def test_html_200_with_env_like_text_does_not_false_positive_exp01(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/.env":
                return httpx.Response(
                    200,
                    headers={"Content-Type": "text/html; charset=utf-8"},
                    text="<html><body><p>APP_ENV=demo</p></body></html>",
                )
            return httpx.Response(404, text="Not Found")

        with _make_mock_client(handler) as client:
            by_id = _results_by_id(run_checks("https://app.local/", client=client))

        assert by_id["EXP-01"]["resposta"] == "ok"


class TestAdminAndDocsChecks:
    """Testes de exposição de painéis /admin e documentações de API (EXP-02)."""

    @pytest.mark.parametrize(
        ("path", "body", "content_type"),
        [
            (
                "/admin",
                "<html><body><h1>Painel Administrativo</h1><p>Gerenciar usuários</p></body></html>",
                "text/html",
            ),
            (
                "/docs",
                "<html><body><div id='swagger-ui'>Swagger UI</div></body></html>",
                "text/html",
            ),
            (
                "/redoc",
                "<html><body><redoc spec-url='/openapi.json'></redoc></body></html>",
                "text/html",
            ),
            (
                "/openapi.json",
                '{"openapi": "3.1.0", "info": {"title": "Demo"}, "paths": {}}',
                "application/json",
            ),
        ],
    )
    def test_exposed_admin_or_docs_reports_failure(
        self,
        path: str,
        body: str,
        content_type: str,
    ) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == path:
                return httpx.Response(200, headers={"Content-Type": content_type}, text=body)
            return httpx.Response(404, text="Not Found")

        with _make_mock_client(handler) as client:
            by_id = _results_by_id(run_checks("https://app.local/", client=client))

        assert by_id["EXP-02"]["resposta"] == "falha"
        assert path in by_id["EXP-02"]["evidencia"]

    def test_admin_login_form_and_redirect_are_excluded(self) -> None:
        def handler_login(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/admin":
                return httpx.Response(
                    200,
                    headers={"Content-Type": "text/html"},
                    text='<html><body><h1>Painel Administrativo</h1><form><input type="password" name="pwd"></form></body></html>',
                )
            return httpx.Response(404, text="Not Found")

        with _make_mock_client(handler_login) as client:
            by_id = _results_by_id(run_checks("https://app.local/", client=client))
        assert by_id["EXP-02"]["resposta"] == "ok"

        def handler_redirect(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/admin":
                return httpx.Response(302, headers={"Location": "/login"})
            return httpx.Response(404, text="Not Found")

        with _make_mock_client(handler_redirect) as client:
            by_id = _results_by_id(run_checks("https://app.local/", client=client))
        assert by_id["EXP-02"]["resposta"] == "ok"

    def test_spa_catch_all_200_html_does_not_false_positive_exp02(self) -> None:
        spa_html = "<!DOCTYPE html><html><body><div id='app'>Painel Administrativo</div></body></html>"

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, headers={"Content-Type": "text/html"}, text=spa_html)

        with _make_mock_client(handler) as client:
            by_id = _results_by_id(run_checks("https://app.local/", client=client))

        assert by_id["EXP-02"]["resposta"] == "ok"


class TestErrorLeakageChecks:
    """Testes de vazamento em respostas e páginas de erro (ERR-01)."""

    @pytest.mark.parametrize(
        ("status_code", "body"),
        [
            (404, 'Traceback (most recent call last):\n  File "app.py", line 42, in view\n'),
            (500, "sqlite3.OperationalError: no such table: users"),
            (404, "Error page - DEBUG = True - Werkzeug Debugger"),
            (404, "Internal error running Python/3.12.1 and FastAPI/0.115.0"),
        ],
    )
    def test_error_probe_leaking_internal_details_reports_failure(
        self,
        status_code: int,
        body: str,
    ) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/":
                return httpx.Response(200, text="<html><body>Home</body></html>")
            return httpx.Response(status_code, text=body)

        with _make_mock_client(handler) as client:
            by_id = _results_by_id(run_checks("https://app.local/", client=client))

        assert by_id["ERR-01"]["resposta"] == "falha"

    def test_initial_response_with_traceback_reports_failure(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/":
                return httpx.Response(200, text="Traceback (most recent call last):\n  File 'main.py', line 1")
            return httpx.Response(404, text="Not Found")

        with _make_mock_client(handler) as client:
            by_id = _results_by_id(run_checks("https://app.local/", client=client))

        assert by_id["ERR-01"]["resposta"] == "falha"

    def test_generic_404_and_clean_home_report_ok(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/":
                return httpx.Response(200, text="<html><body>Powered by Python/3.12</body></html>")
            return httpx.Response(404, json={"detail": "Recurso não encontrado."})

        with _make_mock_client(handler) as client:
            by_id = _results_by_id(run_checks("https://app.local/", client=client))

        assert by_id["ERR-01"]["resposta"] == "ok"

    def test_secondary_probe_http_error_does_not_abort_scan(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/.env":
                raise httpx.ReadTimeout("probe timeout", request=request)
            if request.url.path == "/":
                return httpx.Response(200, text="<html><body>Home</body></html>")
            return httpx.Response(404, text="Not Found")

        with _make_mock_client(handler) as client:
            results = run_checks("https://app.local/", client=client)

        assert len(results) == 11
        by_id = _results_by_id(results)
        assert by_id["EXP-01"]["resposta"] == "ok"
        assert by_id["ERR-01"]["resposta"] == "ok"

    def test_bounded_body_read_and_evidence_limit(self) -> None:
        huge_env = "APP_ENV=demo\n" + ("A=1\n" * 20000)

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/.env":
                return httpx.Response(200, headers={"Content-Type": "text/plain"}, text=huge_env)
            if request.url.path == "/":
                return httpx.Response(200, headers={"Content-Security-Policy": "default-src " + " ".join(f"https://host{i}.local" for i in range(200))}, text="ok")
            return httpx.Response(404, text="Not Found")

        with _make_mock_client(handler) as client:
            results = run_checks("https://app.local/", client=client)

        assert all(len(item["evidencia"]) <= 2000 for item in results)
        by_id = _results_by_id(results)
        assert by_id["EXP-01"]["resposta"] == "falha"
