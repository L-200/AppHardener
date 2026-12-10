"""Ponto de entrada FastAPI do AppHardener (Módulo P1 - Backend e Dados)."""

from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
import logging
from pathlib import Path
import sys

if __package__ in (None, ""):
    _repo_root = str(Path(__file__).resolve().parent.parent)
    if _repo_root not in sys.path:
        sys.path.insert(0, _repo_root)

import uvicorn
from fastapi import FastAPI, HTTPException, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from backend.config import FRONTEND_DIR, HOST, PORT, is_docs_enabled  # noqa: E402
from backend.database import init_db  # noqa: E402
from backend.routers import apps, checklist, findings, scan  # noqa: E402

logger = logging.getLogger("apphardener")

PERMISSIONS_POLICY = "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
STRIPPED_RESPONSE_HEADERS = (
    "server",
    "x-powered-by",
    "x-aspnet-version",
    "x-aspnetmvc-version",
)


def _apply_security_headers(response: Response) -> Response:
    """Aplica cabeçalhos defensivos e remove cabeçalhos de tecnologia/versão."""
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Content-Security-Policy"] = "default-src 'self'"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Cache-Control"] = "no-store"
    response.headers["Permissions-Policy"] = PERMISSIONS_POLICY
    for header in STRIPPED_RESPONSE_HEADERS:
        if header in response.headers:
            del response.headers[header]
    return response


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    """Inicializa o schema SQLite na inicialização da aplicação."""
    init_db()
    yield


def create_app(*, enable_docs: bool | None = None) -> FastAPI:
    """Fábrica da aplicação FastAPI com endurecimento de headers, docs e erros."""
    docs_enabled = is_docs_enabled() if enable_docs is None else enable_docs
    application = FastAPI(
        title="AppHardener API",
        description="API local de diagnóstico de segurança e hardening de aplicações web.",
        version="0.2.0",
        lifespan=lifespan,
        docs_url="/docs" if docs_enabled else None,
        redoc_url="/redoc" if docs_enabled else None,
        openapi_url="/openapi.json" if docs_enabled else None,
    )

    application.add_middleware(
        CORSMiddleware,
        allow_origins=list(
            dict.fromkeys([f"http://127.0.0.1:{PORT}", f"http://localhost:{PORT}"])
        ),
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type", "Accept"],
    )

    @application.middleware("http")
    async def add_security_headers(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        """Adiciona cabeçalhos de segurança defensivos em todas as respostas da API."""
        response = await call_next(request)
        return _apply_security_headers(response)

    @application.exception_handler(Exception)
    async def unhandled_exception_handler(
        request: Request,
        _: Exception,
    ) -> JSONResponse:
        """Trata exceções inesperadas sem expor stack trace, SQL ou caminhos internos."""
        logger.exception(
            "Erro interno inesperado ao processar %s %s",
            request.method,
            request.url.path,
        )
        response = JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "Erro interno do servidor."},
        )
        _apply_security_headers(response)
        return response

    @application.get("/health", tags=["Health"])
    def health_check() -> dict[str, str]:
        """Verifica a disponibilidade da API."""
        return {"status": "ok"}

    application.include_router(apps.router)
    application.include_router(checklist.router)
    application.include_router(findings.router)
    application.include_router(scan.router)

    for _static_dir in ("css", "js", "assets", "vendor"):
        _candidate = FRONTEND_DIR / _static_dir
        if _candidate.is_dir():
            application.mount(
                f"/{_static_dir}",
                StaticFiles(directory=str(_candidate)),
                name=f"frontend-{_static_dir}",
            )

    @application.get("/", include_in_schema=False)
    @application.get("/index.html", include_in_schema=False)
    def serve_frontend() -> FileResponse:
        """Serve a interface web estática do AppHardener a partir de frontend/."""
        index_file = FRONTEND_DIR / "index.html"
        if not index_file.is_file():
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Interface web não encontrada.",
            )
        return FileResponse(index_file, media_type="text/html; charset=utf-8")

    return application


app = create_app()


if __name__ == "__main__":
    uvicorn.run(
        "backend.main:app",
        host=HOST,
        port=PORT,
        reload=False,
        server_header=False,
    )
