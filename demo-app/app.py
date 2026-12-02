"""Aplicação-alvo de demonstração do AppHardener (Módulo P4 - Fase 1).

Disponibiliza dois modos para demonstração comparativa ("antes e depois"):
- ``vulnerable``: sem cabeçalhos defensivos, com exposição de banner e cookie inseguro.
- ``hardened``: com CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy,
  banner suprimido, documentação interativa desabilitada e cookie com HttpOnly/Secure/SameSite.

Aviso ético: aplicação estritamente didática, configurada para escutar apenas em 127.0.0.1.
"""

from __future__ import annotations

import argparse
import html
import os
import secrets
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Literal
from urllib.parse import parse_qs

import uvicorn
from fastapi import FastAPI, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

DemoMode = Literal["vulnerable", "hardened"]

VALID_MODES: frozenset[str] = frozenset({"vulnerable", "hardened"})
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8001
STATIC_DIR = Path(__file__).resolve().parent / "static"

HARDENED_CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "object-src 'none'; "
    "frame-ancestors 'none'"
)


def _normalize_mode(mode: str) -> DemoMode:
    cleaned = mode.strip().lower()
    if cleaned not in VALID_MODES:
        raise ValueError(
            f"Modo inválido para demo-app: '{mode}'. Use 'vulnerable' ou 'hardened'."
        )
    return cleaned  # type: ignore[return-value]


def _set_demo_session_cookie(response: Response, *, hardened: bool, token: str) -> None:
    if hardened:
        response.set_cookie(
            key="demo_session",
            value=token,
            path="/",
            httponly=True,
            secure=True,
            samesite="strict",
        )
    else:
        # Propositalmente sem HttpOnly, Secure e SameSite para demonstrar falha em AUTH-03
        response.headers.append("set-cookie", f"demo_session={token}; Path=/")


def _render_home_html(*, hardened: bool, feedback: str | None = None) -> str:
    mode_label = "ENDURECIDO (HARDENED)" if hardened else "VULNERÁVEL (ANTES DO HARDENING)"
    badge_class = "badge-hardened" if hardened else "badge-vulnerable"

    controls = [
        ("Content-Security-Policy (HDR-01)", "Configurado (restritivo)" if hardened else "Ausente"),
        ("X-Frame-Options (HDR-02)", "DENY" if hardened else "Ausente"),
        ("Strict-Transport-Security (HDR-03)", "max-age=31536000; includeSubDomains" if hardened else "Ausente"),
        ("X-Content-Type-Options (HDR-04)", "nosniff" if hardened else "Ausente"),
        ("Referrer-Policy (HDR-05)", "strict-origin-when-cross-origin" if hardened else "Ausente"),
        ("Cookie de sessão (AUTH-03)", "HttpOnly, Secure, SameSite=Strict" if hardened else "Sem flags de proteção"),
        ("Banner do servidor (NET-01)", "Suprimido" if hardened else "Exposto (Server e X-Powered-By)"),
        ("Docs interativas /docs (EXP-02)", "Desabilitadas" if hardened else "Expostas publicamente"),
    ]

    rows_html = "\n".join(
        f"<tr><td>{html.escape(control)}</td><td>{html.escape(state)}</td></tr>"
        for control, state in controls
    )

    feedback_block = (
        f'<div class="feedback">{html.escape(feedback)}</div>'
        if feedback
        else ""
    )

    return f"""<!DOCTYPE html>
<html lang="pt-BR">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Portal Demo — Alvo do AppHardener</title>
  <link rel="stylesheet" href="/static/style.css">
</head>
<body>
  <main>
    <span class="badge {badge_class}">MODO: {html.escape(mode_label)}</span>
    <h1>Portal Demo — Aplicação-Alvo do AppHardener</h1>
    <p>
      Aplicação web local utilizada para demonstrar o diagnóstico passivo de segurança
      e o processo de <em>hardening</em> do projeto integrador AppHardener.
    </p>
    <div class="notice">
      Uso estritamente educacional e local (<code>127.0.0.1</code>). Não utilize dados
      ou credenciais reais neste ambiente de demonstração.
    </div>

    <h2>Estado dos Controles nesta Execução</h2>
    <table>
      <thead>
        <tr>
          <th>Controle / Item</th>
          <th>Estado Atual</th>
        </tr>
      </thead>
      <tbody>
        {rows_html}
      </tbody>
    </table>

    <h2>Sessão Didática (Teste de Flags de Cookie)</h2>
    <form method="post" action="/login">
      <label>
        Nome de usuário didático
        <input type="text" name="username" placeholder="ex.: estudante" maxlength="40" required>
      </label>
      <button type="submit">Iniciar sessão demo</button>
    </form>
    {feedback_block}
  </main>
</body>
</html>
"""


def create_app(mode: str = "vulnerable") -> FastAPI:
    """Cria uma instância FastAPI do demo-app no modo ``vulnerable`` ou ``hardened``."""
    resolved_mode = _normalize_mode(mode)
    hardened = resolved_mode == "hardened"

    demo_app = FastAPI(
        title="AppHardener Demo Target",
        description="Aplicação-alvo de demonstração (antes e depois do hardening).",
        version="0.1.0",
        docs_url=None if hardened else "/docs",
        redoc_url=None if hardened else "/redoc",
        openapi_url=None if hardened else "/openapi.json",
    )

    if STATIC_DIR.is_dir():
        demo_app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @demo_app.middleware("http")
    async def posture_headers_middleware(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        response = await call_next(request)
        if hardened:
            response.headers["Content-Security-Policy"] = HARDENED_CSP
            response.headers["X-Frame-Options"] = "DENY"
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
            response.headers["X-Content-Type-Options"] = "nosniff"
            response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
            response.headers["Cache-Control"] = "no-store"
            if "server" in response.headers:
                del response.headers["server"]
            if "x-powered-by" in response.headers:
                del response.headers["x-powered-by"]
        else:
            # Exposição proposital de tecnologia e versão para demonstrar falha em NET-01
            response.headers["Server"] = "DemoApp/1.0 Python/3.12"
            response.headers["X-Powered-By"] = "FastAPI-Demo/0.1"
        return response

    @demo_app.get("/", response_class=HTMLResponse)
    def home() -> HTMLResponse:
        token = secrets.token_urlsafe(24) if hardened else "sessao-demo-sem-flags"
        response = HTMLResponse(content=_render_home_html(hardened=hardened))
        _set_demo_session_cookie(response, hardened=hardened, token=token)
        return response

    @demo_app.post("/login", response_class=HTMLResponse)
    async def demo_login(request: Request) -> HTMLResponse:
        raw_body = (await request.body())[:1024].decode("utf-8", errors="replace")
        form_data = parse_qs(raw_body)
        raw_username = (form_data.get("username") or [""])[0].strip()[:40]
        if not raw_username:
            return HTMLResponse(
                content=_render_home_html(
                    hardened=hardened,
                    feedback="Informe um nome de usuário didático válido.",
                ),
                status_code=400,
            )

        token = secrets.token_urlsafe(24) if hardened else "sessao-demo-login-insegura"
        message = (
            f"Sessão didática iniciada para '{raw_username}' com cookie protegido."
            if hardened
            else f"Sessão didática iniciada para '{raw_username}' com cookie sem flags de segurança."
        )
        response = HTMLResponse(content=_render_home_html(hardened=hardened, feedback=message))
        _set_demo_session_cookie(response, hardened=hardened, token=token)
        return response

    @demo_app.get("/health", response_class=JSONResponse)
    def health() -> dict[str, str]:
        return {
            "status": "ok",
            "mode": resolved_mode,
            "app": "AppHardener Demo Target",
        }

    return demo_app


vulnerable_app = create_app("vulnerable")
hardened_app = create_app("hardened")
app = create_app(os.getenv("DEMO_APP_MODE", "vulnerable"))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python demo-app/app.py",
        description="Executa a aplicação-alvo de demonstração do AppHardener em 127.0.0.1.",
    )
    parser.add_argument(
        "--mode",
        choices=("vulnerable", "hardened"),
        default=os.getenv("DEMO_APP_MODE", "vulnerable"),
        help="Modo de execução da aplicação-alvo (padrão: vulnerable).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=DEFAULT_PORT,
        help=f"Porta local em 127.0.0.1 (padrão: {DEFAULT_PORT}).",
    )
    return parser


def main() -> int:
    args = build_parser().parse_args()
    target_app = create_app(args.mode)
    hardened = args.mode == "hardened"
    uvicorn.run(
        target_app,
        host=DEFAULT_HOST,
        port=args.port,
        server_header=not hardened,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
