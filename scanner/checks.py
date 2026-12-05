"""Verificações passivas de headers, cookies, banner, HTTPS, exposição e erros (P4 - Fase 3)."""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from scanner.http_client import FetchResult, ProbeResponse

CONTRACT_ANSWER_FIELDS: tuple[str, ...] = (
    "app_id",
    "item_id",
    "resposta",
    "origem",
    "evidencia",
)

MAX_EVIDENCE_LENGTH = 2000

VALID_X_FRAME_OPTIONS: frozenset[str] = frozenset({"deny", "sameorigin"})

RESTRICTIVE_REFERRER_POLICIES: frozenset[str] = frozenset(
    {
        "no-referrer",
        "same-origin",
        "strict-origin",
        "strict-origin-when-cross-origin",
    }
)

SAFE_SAMESITE_VALUES: frozenset[str] = frozenset({"lax", "strict"})

EXPOSED_POWERED_BY_HEADERS: tuple[str, ...] = (
    "x-powered-by",
    "x-aspnet-version",
    "x-aspnetmvc-version",
)

KNOWN_SERVER_TOKENS: tuple[str, ...] = (
    "apache",
    "nginx",
    "uvicorn",
    "gunicorn",
    "werkzeug",
    "waitress",
    "hypercorn",
    "daphne",
    "tornado",
    "flask",
    "django",
    "fastapi",
    "express",
    "iis",
    "microsoft-iis",
    "jetty",
    "tomcat",
    "php",
    "python",
    "openresty",
    "caddy",
    "lighttpd",
    "kestrel",
    "demoapp",
)

_MAX_AGE_PATTERN = re.compile(r"(?:^|;)\s*max-age\s*=\s*(\d+)(?:\s*;|\s*$)", re.IGNORECASE)
_VERSION_PATTERN = re.compile(r"/\s*\d|\b\d+\.\d+")

SENSITIVE_EXPOSED_PATHS: tuple[str, ...] = (
    "/.git/HEAD",
    "/.env",
    "/backup.sql",
    "/database.db",
)
ADMIN_AND_DOCS_PATHS: tuple[str, ...] = (
    "/admin",
    "/docs",
    "/redoc",
    "/openapi.json",
)
ALL_PASSIVE_PROBE_PATHS: tuple[str, ...] = SENSITIVE_EXPOSED_PATHS + ADMIN_AND_DOCS_PATHS

_GIT_HEAD_PATTERN = re.compile(
    r"(?:^ref:\s*refs/|\b[0-9a-f]{40}\b)",
    re.IGNORECASE | re.MULTILINE,
)
_ENV_LINE_PATTERN = re.compile(r"^[A-Z][A-Z0-9_]{1,63}\s*=\s*\S+", re.MULTILINE)
_SQL_DUMP_PATTERN = re.compile(
    r"\b(?:CREATE\s+TABLE|INSERT\s+INTO|PRAGMA\s+foreign_keys)\b|--\s*(?:MySQL|PostgreSQL|SQLite)\s+dump",
    re.IGNORECASE,
)
_ADMIN_PANEL_PATTERN = re.compile(
    r"(?:painel\s+administrativo|admin(?:istration)?\s+(?:panel|console|dashboard)|django\s+administration|gerenciar\s+usu[aá]rios)",
    re.IGNORECASE,
)
_PASSWORD_INPUT_PATTERN = re.compile(r"""type\s*=\s*['"]?password['"]?""", re.IGNORECASE)

_ERROR_LEAK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("stack trace Python", re.compile(r"Traceback\s+\(most recent call last\):", re.IGNORECASE)),
    ("referência de arquivo/linha", re.compile(r'File\s+"[^"]+",\s+line\s+\d+')),
    (
        "erro SQL exposto",
        re.compile(
            r"sqlite3\.(?:OperationalError|DatabaseError|ProgrammingError|IntegrityError)"
            r"|SQLSTATE\[|You have an error in your SQL syntax|psycopg2\.\w*Error|pymysql\.err\.",
            re.IGNORECASE,
        ),
    ),
    (
        "modo debug ativo",
        re.compile(
            r"\bDEBUG\s*=\s*True\b|Werkzeug\s+Debugger|Server Error in '/' Application|Whoops!\s*There was an error",
            re.IGNORECASE,
        ),
    ),
)
_ERROR_VERSION_PATTERN = re.compile(
    r"\b(?:Python|Werkzeug|FastAPI|Starlette|Django|Flask|Uvicorn|Express|Node\.js|PHP|ASP\.NET)/\d+(?:\.\d+)*",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class ParsedCookie:
    """Representação estruturada de um cabeçalho Set-Cookie."""

    name: str
    http_only: bool
    secure: bool
    same_site: str | None


def _truncate_evidence(text: str) -> str:
    cleaned = text.strip()
    if len(cleaned) <= MAX_EVIDENCE_LENGTH:
        return cleaned
    return cleaned[: MAX_EVIDENCE_LENGTH - 3].rstrip() + "..."


def _make_answer(
    item_id: str,
    resposta: str,
    evidencia: str,
    *,
    app_id: int | None = None,
) -> dict[str, Any]:
    return {
        "app_id": app_id,
        "item_id": item_id,
        "resposta": resposta,
        "origem": "scanner",
        "evidencia": _truncate_evidence(evidencia),
    }


def _parse_csp_directives(policy: str) -> dict[str, list[str]]:
    directives: dict[str, list[str]] = {}
    for raw_part in policy.split(";"):
        part = raw_part.strip()
        if not part:
            continue
        tokens = part.split()
        name = tokens[0].lower()
        # Segundo a especificação CSP, a primeira ocorrência de uma diretiva prevalece
        if name not in directives:
            directives[name] = [token.lower() for token in tokens[1:]]
    return directives


def parse_set_cookie(raw_header: str) -> ParsedCookie:
    """Extrai o nome e as flags de segurança (HttpOnly, Secure, SameSite) de um Set-Cookie."""
    segments = [segment.strip() for segment in raw_header.split(";") if segment.strip()]
    if not segments:
        return ParsedCookie(name="<desconhecido>", http_only=False, secure=False, same_site=None)

    first = segments[0]
    name = first.split("=", 1)[0].strip() or "<desconhecido>"

    http_only = False
    secure = False
    same_site: str | None = None

    for attr in segments[1:]:
        if "=" in attr:
            key, value = attr.split("=", 1)
            key_lower = key.strip().lower()
            value_clean = value.strip()
            if key_lower == "samesite":
                same_site = value_clean
        else:
            attr_lower = attr.lower()
            if attr_lower == "httponly":
                http_only = True
            elif attr_lower == "secure":
                secure = True

    return ParsedCookie(
        name=name,
        http_only=http_only,
        secure=secure,
        same_site=same_site,
    )


def check_csp(result: FetchResult, *, app_id: int | None = None) -> dict[str, Any]:
    """Verifica presença e restritividade básica de Content-Security-Policy (HDR-01)."""
    csp = result.headers.get("content-security-policy")
    if not csp or not csp.strip():
        return _make_answer(
            "HDR-01",
            "falha",
            f"Header Content-Security-Policy ausente na resposta de GET {result.request_path}.",
            app_id=app_id,
        )

    directives = _parse_csp_directives(csp)
    issues: list[str] = []

    if not directives:
        issues.append("política vazia ou sem diretivas válidas")
    else:
        default_sources = directives.get("default-src", [])
        script_sources = directives.get("script-src", default_sources)

        if "*" in default_sources:
            issues.append("diretiva default-src permite origem curinga '*'")
        if "*" in script_sources and "script-src" in directives:
            issues.append("diretiva script-src permite origem curinga '*'")
        if "'unsafe-inline'" in script_sources:
            issues.append("permite 'unsafe-inline' para scripts")
        if "'unsafe-eval'" in script_sources:
            issues.append("permite 'unsafe-eval' para scripts")

    if issues:
        return _make_answer(
            "HDR-01",
            "falha",
            f"Header Content-Security-Policy permissivo ({'; '.join(issues)}): {csp.strip()}",
            app_id=app_id,
        )

    return _make_answer(
        "HDR-01",
        "ok",
        f"Header Content-Security-Policy presente e restritivo: {csp.strip()}",
        app_id=app_id,
    )


def check_x_frame_options(result: FetchResult, *, app_id: int | None = None) -> dict[str, Any]:
    """Verifica presença e valor seguro de X-Frame-Options (HDR-02)."""
    raw_value = result.headers.get("x-frame-options")
    if not raw_value or not raw_value.strip():
        return _make_answer(
            "HDR-02",
            "falha",
            f"Header X-Frame-Options ausente na resposta de GET {result.request_path}.",
            app_id=app_id,
        )

    normalized = raw_value.strip().lower()
    if normalized not in VALID_X_FRAME_OPTIONS:
        return _make_answer(
            "HDR-02",
            "falha",
            f"Header X-Frame-Options com valor inválido ou obsoleto: '{raw_value.strip()}' "
            "(esperado DENY ou SAMEORIGIN).",
            app_id=app_id,
        )

    return _make_answer(
        "HDR-02",
        "ok",
        f"Header X-Frame-Options configurado corretamente: {raw_value.strip()}.",
        app_id=app_id,
    )


def check_hsts(result: FetchResult, *, app_id: int | None = None) -> dict[str, Any]:
    """Verifica presença e max-age positivo de Strict-Transport-Security (HDR-03)."""
    raw_value = result.headers.get("strict-transport-security")
    if not raw_value or not raw_value.strip():
        return _make_answer(
            "HDR-03",
            "falha",
            f"Header Strict-Transport-Security ausente na resposta de GET {result.request_path}.",
            app_id=app_id,
        )

    match = _MAX_AGE_PATTERN.search(raw_value.strip())
    if not match:
        return _make_answer(
            "HDR-03",
            "falha",
            f"Header Strict-Transport-Security sem diretiva max-age válida: '{raw_value.strip()}'.",
            app_id=app_id,
        )

    max_age = int(match.group(1))
    if max_age <= 0:
        return _make_answer(
            "HDR-03",
            "falha",
            f"Header Strict-Transport-Security com max-age={max_age} (deve ser maior que 0).",
            app_id=app_id,
        )

    final_scheme = urlsplit(result.final_url).scheme.lower()
    suffix = (
        " Observação: resposta obtida via HTTP; navegadores só aplicam HSTS sobre HTTPS."
        if final_scheme != "https"
        else ""
    )
    return _make_answer(
        "HDR-03",
        "ok",
        f"Header Strict-Transport-Security presente ({raw_value.strip()}).{suffix}",
        app_id=app_id,
    )


def check_x_content_type_options(
    result: FetchResult,
    *,
    app_id: int | None = None,
) -> dict[str, Any]:
    """Verifica presença de X-Content-Type-Options: nosniff (HDR-04)."""
    raw_value = result.headers.get("x-content-type-options")
    if not raw_value or not raw_value.strip():
        return _make_answer(
            "HDR-04",
            "falha",
            f"Header X-Content-Type-Options ausente na resposta de GET {result.request_path}.",
            app_id=app_id,
        )

    if raw_value.strip().lower() != "nosniff":
        return _make_answer(
            "HDR-04",
            "falha",
            f"Header X-Content-Type-Options com valor inesperado: '{raw_value.strip()}' "
            "(esperado 'nosniff').",
            app_id=app_id,
        )

    return _make_answer(
        "HDR-04",
        "ok",
        "Header X-Content-Type-Options configurado corretamente como 'nosniff'.",
        app_id=app_id,
    )


def check_referrer_policy(result: FetchResult, *, app_id: int | None = None) -> dict[str, Any]:
    """Verifica presença e valor restritivo de Referrer-Policy (HDR-05)."""
    raw_value = result.headers.get("referrer-policy")
    if not raw_value or not raw_value.strip():
        return _make_answer(
            "HDR-05",
            "falha",
            f"Header Referrer-Policy ausente na resposta de GET {result.request_path}.",
            app_id=app_id,
        )

    policies = [token.strip().lower() for token in raw_value.split(",") if token.strip()]
    effective_policy = policies[-1] if policies else ""

    if effective_policy not in RESTRICTIVE_REFERRER_POLICIES:
        return _make_answer(
            "HDR-05",
            "falha",
            f"Header Referrer-Policy permissivo ou não recomendado: '{raw_value.strip()}'.",
            app_id=app_id,
        )

    return _make_answer(
        "HDR-05",
        "ok",
        f"Header Referrer-Policy restritivo configurado: {raw_value.strip()}.",
        app_id=app_id,
    )


def check_cookies(result: FetchResult, *, app_id: int | None = None) -> dict[str, Any]:
    """Verifica flags HttpOnly, Secure e SameSite (Lax/Strict) nos cabeçalhos Set-Cookie (AUTH-03)."""
    if not result.set_cookie_headers:
        return _make_answer(
            "AUTH-03",
            "nao_verificado",
            f"Nenhum cabeçalho Set-Cookie retornado na resposta de GET {result.request_path}; "
            "verificar cookies de sessão manualmente após autenticação.",
            app_id=app_id,
        )

    parsed_cookies = [parse_set_cookie(raw) for raw in result.set_cookie_headers]
    problems: list[str] = []

    for cookie in parsed_cookies:
        missing_flags: list[str] = []
        if not cookie.http_only:
            missing_flags.append("HttpOnly")
        if not cookie.secure:
            missing_flags.append("Secure")

        if cookie.same_site is None:
            missing_flags.append("SameSite")
        elif cookie.same_site.lower() not in SAFE_SAMESITE_VALUES:
            missing_flags.append(f"SameSite seguro (valor atual: {cookie.same_site})")

        if missing_flags:
            problems.append(f"cookie '{cookie.name}' sem {', '.join(missing_flags)}")

    if problems:
        return _make_answer(
            "AUTH-03",
            "falha",
            f"Cookies com flags de segurança ausentes ou inseguras: {'; '.join(problems)}.",
            app_id=app_id,
        )

    cookie_names = ", ".join(cookie.name for cookie in parsed_cookies)
    return _make_answer(
        "AUTH-03",
        "ok",
        f"Todos os cookies retornados ({cookie_names}) possuem HttpOnly, Secure e SameSite adequado.",
        app_id=app_id,
    )


def check_server_banner(result: FetchResult, *, app_id: int | None = None) -> dict[str, Any]:
    """Verifica exposição de banner/versão do servidor ou framework em headers HTTP (NET-01)."""
    exposed: list[str] = []

    server_header = result.headers.get("server")
    if server_header and server_header.strip():
        server_clean = server_header.strip()
        server_lower = server_clean.lower()
        has_version = bool(_VERSION_PATTERN.search(server_clean))
        has_known_token = any(token in server_lower for token in KNOWN_SERVER_TOKENS)
        if has_version or has_known_token:
            exposed.append(f"Server: {server_clean}")

    for header_name in EXPOSED_POWERED_BY_HEADERS:
        header_value = result.headers.get(header_name)
        if header_value and header_value.strip():
            exposed.append(f"{header_name}: {header_value.strip()}")

    if exposed:
        return _make_answer(
            "NET-01",
            "falha",
            f"Cabeçalhos expõem tecnologia ou versão do servidor: {'; '.join(exposed)}.",
            app_id=app_id,
        )

    return _make_answer(
        "NET-01",
        "ok",
        "Nenhum cabeçalho de banner detalhado (Server com versão/tecnologia ou X-Powered-By) detectado.",
        app_id=app_id,
    )


def check_https_redirect(result: FetchResult, *, app_id: int | None = None) -> dict[str, Any]:
    """Verifica uso de HTTPS ou redirecionamento automático de HTTP para HTTPS (DATA-01)."""
    initial_scheme = urlsplit(result.initial_url).scheme.lower()
    if initial_scheme == "https":
        return _make_answer(
            "DATA-01",
            "ok",
            f"Aplicação acessada diretamente via HTTPS ({result.final_url}).",
            app_id=app_id,
        )

    if result.redirected_to_https:
        first_https_hop = next(
            (hop for hop in result.redirect_chain if urlsplit(hop[2]).scheme.lower() == "https"),
            None,
        )
        detail = (
            f"HTTP {first_https_hop[1]} para {first_https_hop[2]}"
            if first_https_hop
            else result.final_url
        )
        return _make_answer(
            "DATA-01",
            "ok",
            f"Redirecionamento automático de HTTP para HTTPS detectado ({detail}).",
            app_id=app_id,
        )

    return _make_answer(
        "DATA-01",
        "falha",
        f"Aplicação respondeu em HTTP ({result.final_url}) sem redirecionamento automático para HTTPS.",
        app_id=app_id,
    )


def _matches_not_found_baseline(probe: ProbeResponse, baseline: ProbeResponse | None) -> bool:
    if baseline is None:
        return False
    if probe.status_code != 200 or baseline.status_code != 200:
        return False
    norm_probe = " ".join(probe.body.split())
    norm_baseline = " ".join(baseline.body.split())
    return bool(norm_probe) and norm_probe == norm_baseline


def _is_html_response(probe: ProbeResponse) -> bool:
    content_type = probe.content_type.lower()
    if "html" in content_type:
        return True
    stripped = probe.body.lstrip().lower()
    return stripped.startswith("<!doctype html") or stripped.startswith("<html")


def _matches_sensitive_file_signature(probe: ProbeResponse) -> bool:
    if _is_html_response(probe):
        return False
    if probe.path == "/.git/HEAD":
        return bool(_GIT_HEAD_PATTERN.search(probe.body))
    if probe.path == "/.env":
        return bool(_ENV_LINE_PATTERN.search(probe.body))
    if probe.path == "/backup.sql":
        return bool(_SQL_DUMP_PATTERN.search(probe.body))
    if probe.path == "/database.db":
        return "SQLite format 3" in probe.body[:64]
    return False


def _matches_openapi_signature(probe: ProbeResponse) -> bool:
    stripped = probe.body.lstrip()
    if not stripped.startswith("{"):
        return False
    try:
        parsed = json.loads(probe.body)
    except ValueError:
        return (
            '"paths"' in probe.body
            and ('"openapi"' in probe.body or '"swagger"' in probe.body)
        )
    return (
        isinstance(parsed, dict)
        and "paths" in parsed
        and ("openapi" in parsed or "swagger" in parsed)
    )


def _matches_admin_or_docs_signature(probe: ProbeResponse) -> bool:
    body_lower = probe.body.lower()
    if probe.path == "/openapi.json":
        return _matches_openapi_signature(probe)
    if probe.path == "/docs":
        return any(
            marker in body_lower
            for marker in ("swagger-ui", "swaggeruibundle", "swagger ui", "openapi.json")
        )
    if probe.path == "/redoc":
        return "redoc" in body_lower or "spec-url" in body_lower
    if probe.path == "/admin":
        if _PASSWORD_INPUT_PATTERN.search(probe.body):
            return False
        return bool(_ADMIN_PANEL_PATTERN.search(probe.body))
    return False


def check_exposed_paths(result: FetchResult, *, app_id: int | None = None) -> dict[str, Any]:
    """Verifica exposição pública de arquivos sensíveis comuns (EXP-01)."""
    probe_map = {probe.path: probe for probe in result.path_probes}
    exposed: list[str] = []

    for path in SENSITIVE_EXPOSED_PATHS:
        probe = probe_map.get(path)
        if probe is None or probe.status_code != 200:
            continue
        if _matches_not_found_baseline(probe, result.not_found_probe):
            continue
        if _matches_sensitive_file_signature(probe):
            exposed.append(f"GET {probe.path} (HTTP {probe.status_code})")

    if exposed:
        return _make_answer(
            "EXP-01",
            "falha",
            f"Caminhos ou arquivos sensíveis expostos publicamente: {', '.join(exposed)}.",
            app_id=app_id,
        )

    return _make_answer(
        "EXP-01",
        "ok",
        "Nenhum arquivo sensível (.git/HEAD, .env, backup.sql, database.db) exposto nos caminhos verificados.",
        app_id=app_id,
    )


def check_admin_and_docs(result: FetchResult, *, app_id: int | None = None) -> dict[str, Any]:
    """Verifica exposição pública de painéis administrativos e docs de API (EXP-02)."""
    probe_map = {probe.path: probe for probe in result.path_probes}
    exposed: list[str] = []

    for path in ADMIN_AND_DOCS_PATHS:
        probe = probe_map.get(path)
        if probe is None or probe.status_code != 200:
            continue
        if _matches_not_found_baseline(probe, result.not_found_probe):
            continue
        if _matches_admin_or_docs_signature(probe):
            exposed.append(f"GET {probe.path} (HTTP {probe.status_code})")

    if exposed:
        return _make_answer(
            "EXP-02",
            "falha",
            f"Painel administrativo ou documentação interativa exposta publicamente: {', '.join(exposed)}.",
            app_id=app_id,
        )

    return _make_answer(
        "EXP-02",
        "ok",
        "Nenhum painel administrativo aberto ou documentação de API (/docs, /redoc, /openapi.json) exposto.",
        app_id=app_id,
    )


def _find_error_leak_labels(body: str, status_code: int) -> list[str]:
    if not body:
        return []
    labels: list[str] = []
    for label, pattern in _ERROR_LEAK_PATTERNS:
        if pattern.search(body):
            labels.append(label)
    if status_code >= 400 and _ERROR_VERSION_PATTERN.search(body):
        labels.append("versão de runtime/framework")
    return labels


def check_error_leakage(result: FetchResult, *, app_id: int | None = None) -> dict[str, Any]:
    """Verifica vazamento de stack traces, SQL, debug ou versões em respostas de erro (ERR-01)."""
    findings: list[str] = []

    initial_labels = _find_error_leak_labels(result.body, result.status_code)
    if initial_labels:
        findings.append(
            f"GET {result.request_path} (HTTP {result.status_code}): {', '.join(initial_labels)}"
        )

    if result.not_found_probe is not None:
        probe = result.not_found_probe
        probe_labels = _find_error_leak_labels(probe.body, probe.status_code)
        if probe_labels:
            findings.append(
                f"GET {probe.path} (HTTP {probe.status_code}): {', '.join(probe_labels)}"
            )

    if findings:
        return _make_answer(
            "ERR-01",
            "falha",
            f"Vazamento de detalhes internos em respostas/páginas de erro: {'; '.join(findings)}.",
            app_id=app_id,
        )

    return _make_answer(
        "ERR-01",
        "ok",
        "Nenhum stack trace, erro SQL ou modo debug detectado na resposta inicial e na rota de erro.",
        app_id=app_id,
    )


CheckFunction = Callable[..., dict[str, Any]]

PASSIVE_CHECKS: tuple[CheckFunction, ...] = (
    check_csp,
    check_x_frame_options,
    check_hsts,
    check_x_content_type_options,
    check_referrer_policy,
    check_cookies,
    check_server_banner,
    check_https_redirect,
    check_exposed_paths,
    check_admin_and_docs,
    check_error_leakage,
)
