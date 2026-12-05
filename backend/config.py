"""Configurações da API e banco de dados do AppHardener"""

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BASE_DIR.parent
DEFAULT_DB_PATH = BASE_DIR / "apphardener.db"
CONTRACTS_DIR = PROJECT_ROOT / "contracts"
FRONTEND_DIR = PROJECT_ROOT / "frontend"

MAX_ANSWERS_BATCH = 200
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8000
ALLOWED_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})
_TRUTHY_ENV_VALUES: frozenset[str] = frozenset({"1", "true", "yes", "on"})


def get_db_path() -> Path:
    """Retorna o caminho do arquivo SQLite configurável via variável de ambiente."""
    env_path = os.getenv("APPHARDENER_DB_PATH")
    if env_path:
        return Path(env_path)
    return DEFAULT_DB_PATH


def validate_host(raw_host: str) -> str:
    """Valida que o host de bind é estritamente loopback local."""
    if not isinstance(raw_host, str):
        raise ValueError("APPHARDENER_HOST deve ser uma string de loopback local.")
    normalized = raw_host.strip().lower()
    if not normalized or normalized not in ALLOWED_LOOPBACK_HOSTS:
        raise ValueError(
            f"APPHARDENER_HOST inválido ({raw_host!r}): apenas bind local em loopback "
            "(127.0.0.1, localhost, ::1) é permitido."
        )
    return normalized


def get_host() -> str:
    """Lê e valida APPHARDENER_HOST com padrão seguro 127.0.0.1."""
    return validate_host(os.getenv("APPHARDENER_HOST", DEFAULT_HOST))


def validate_port(raw_port: str | int) -> int:
    """Valida que a porta TCP é um inteiro no intervalo 1..65535."""
    if isinstance(raw_port, bool):
        raise ValueError(f"APPHARDENER_PORT inválido ({raw_port!r}): booleano não permitido.")
    if isinstance(raw_port, int):
        port = raw_port
    elif isinstance(raw_port, str):
        cleaned = raw_port.strip()
        if not cleaned:
            raise ValueError("APPHARDENER_PORT inválido: valor vazio.")
        try:
            port = int(cleaned)
        except ValueError as exc:
            raise ValueError(f"APPHARDENER_PORT inválido: {raw_port!r}.") from exc
    else:
        raise ValueError(f"APPHARDENER_PORT inválido: {raw_port!r}.")

    if port < 1 or port > 65535:
        raise ValueError(
            f"APPHARDENER_PORT fora do intervalo permitido (1-65535): {port}."
        )
    return port


def get_port() -> int:
    """Lê e valida APPHARDENER_PORT com padrão 8000."""
    return validate_port(os.getenv("APPHARDENER_PORT", str(DEFAULT_PORT)))


def is_docs_enabled() -> bool:
    """Indica se /docs, /redoc e /openapi.json estão habilitados (desativados por padrão)."""
    raw = os.getenv("APPHARDENER_ENABLE_DOCS", "false").strip().lower()
    return raw in _TRUTHY_ENV_VALUES


HOST: str = get_host()
PORT: int = get_port()
