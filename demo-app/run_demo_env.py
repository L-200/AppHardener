"""Inicializador integrado do ambiente de demonstração do AppHardener (P4 - Fase 4).

Sobe em um único comando, exclusivamente em 127.0.0.1:
1. A aplicação principal AppHardener (API + frontend) em http://127.0.0.1:8000.
2. A aplicação-alvo didática (demo-app) em http://127.0.0.1:8001 (vulnerable ou hardened).

Por padrão usa uma cópia temporária de ``demo-app/example.db`` para evitar
alterações acidentais no arquivo versionado no Git.

Exemplos:
    python demo-app/run_demo_env.py --mode vulnerable --db example
    python demo-app/run_demo_env.py --mode hardened --db fresh
    python demo-app/run_demo_env.py --check-only
"""

from __future__ import annotations

import argparse
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import httpx  # noqa: E402

DEMO_APP_DIR = Path(__file__).resolve().parent
DEMO_APP_FILE = DEMO_APP_DIR / "app.py"
SEED_DB_FILE = DEMO_APP_DIR / "seed_db.py"
EXAMPLE_DB_PATH = DEMO_APP_DIR / "example.db"

LOCAL_HOST = "127.0.0.1"
DEFAULT_API_PORT = 8000
DEFAULT_DEMO_PORT = 8001
STARTUP_TIMEOUT_SECONDS = 15.0


def _validate_port(raw_port: int, name: str) -> int:
    if raw_port < 1 or raw_port > 65535:
        raise ValueError(f"{name} fora do intervalo permitido (1-65535): {raw_port}.")
    return raw_port


def _wait_for_health(url: str, timeout_seconds: float) -> httpx.Response:
    deadline = time.monotonic() + timeout_seconds
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        try:
            response = httpx.get(url, timeout=1.5)
            if response.status_code == 200:
                return response
        except httpx.HTTPError as exc:
            last_error = exc
        time.sleep(0.2)
    raise RuntimeError(f"Serviço em {url} não respondeu a tempo: {last_error}")


def _terminate_process(proc: subprocess.Popen[bytes] | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=5.0)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=3.0)


def _prepare_database(
    db_mode: str,
    *,
    in_place: bool,
    tmp_dir: Path,
) -> Path:
    if db_mode == "fresh":
        return tmp_dir / "apphardener_fresh.db"

    if not EXAMPLE_DB_PATH.is_file():
        subprocess.run(
            [sys.executable, str(SEED_DB_FILE), "--force"],
            cwd=str(REPO_ROOT),
            check=True,
        )

    if in_place:
        return EXAMPLE_DB_PATH

    working_copy = tmp_dir / "apphardener_example_copy.db"
    shutil.copy2(EXAMPLE_DB_PATH, working_copy)
    return working_copy


def run_demo_environment(
    *,
    mode: str = "vulnerable",
    db_mode: str = "example",
    api_port: int = DEFAULT_API_PORT,
    demo_port: int = DEFAULT_DEMO_PORT,
    in_place: bool = False,
    check_only: bool = False,
    startup_timeout: float = STARTUP_TIMEOUT_SECONDS,
) -> int:
    """Inicia AppHardener e demo-app localmente e aguarda encerramento ou verificação."""
    _validate_port(api_port, "--api-port")
    _validate_port(demo_port, "--demo-port")
    if api_port == demo_port:
        raise ValueError("--api-port e --demo-port devem ser diferentes.")

    api_url = f"http://{LOCAL_HOST}:{api_port}"
    demo_url = f"http://{LOCAL_HOST}:{demo_port}"

    with tempfile.TemporaryDirectory(prefix="apphardener_demo_") as tmp_name:
        tmp_dir = Path(tmp_name)
        db_path = _prepare_database(db_mode, in_place=in_place, tmp_dir=tmp_dir)

        api_env = {
            **os.environ,
            "APPHARDENER_HOST": LOCAL_HOST,
            "APPHARDENER_PORT": str(api_port),
            "APPHARDENER_DB_PATH": str(db_path),
        }

        api_proc: subprocess.Popen[bytes] | None = None
        demo_proc: subprocess.Popen[bytes] | None = None
        stop_requested = False

        def _handle_stop(signum: int, _frame: object) -> None:
            nonlocal stop_requested
            stop_requested = True

        prev_sigint = signal.signal(signal.SIGINT, _handle_stop)
        prev_sigterm = signal.signal(signal.SIGTERM, _handle_stop)

        try:
            api_proc = subprocess.Popen(
                [sys.executable, "-m", "backend.main"],
                cwd=str(REPO_ROOT),
                env=api_env,
            )
            demo_proc = subprocess.Popen(
                [
                    sys.executable,
                    str(DEMO_APP_FILE),
                    "--mode",
                    mode,
                    "--port",
                    str(demo_port),
                ],
                cwd=str(REPO_ROOT),
            )

            api_health = _wait_for_health(f"{api_url}/health", startup_timeout)
            demo_health = _wait_for_health(f"{demo_url}/health", startup_timeout)

            if "server" in {k.lower() for k in api_health.headers}:
                raise RuntimeError("Cabeçalho Server não deveria ser exposto pela API.")
            if api_health.headers.get("x-frame-options") != "DENY":
                raise RuntimeError("Cabeçalho X-Frame-Options ausente na API.")
            if demo_health.json().get("mode") != mode:
                raise RuntimeError(
                    f"Modo inesperado no demo-app: {demo_health.json().get('mode')!r}."
                )

            print("Ambiente de demonstração do AppHardener pronto:")
            print(f"  AppHardener (dashboard e API): {api_url}")
            print(f"  Aplicação-alvo ({mode}):      {demo_url}")
            print(f"  Banco SQLite em uso:           {db_path}")

            if check_only:
                print("Verificação de inicialização concluída com sucesso.")
                return 0

            print("Pressione Ctrl+C para encerrar ambos os serviços.")
            while not stop_requested:
                if api_proc.poll() is not None:
                    raise RuntimeError(
                        f"Processo do AppHardener encerrou inesperadamente (código {api_proc.returncode})."
                    )
                if demo_proc.poll() is not None:
                    raise RuntimeError(
                        f"Processo do demo-app encerrou inesperadamente (código {demo_proc.returncode})."
                    )
                time.sleep(0.3)

            print("\nEncerrando serviços locais...")
            return 0
        finally:
            signal.signal(signal.SIGINT, prev_sigint)
            signal.signal(signal.SIGTERM, prev_sigterm)
            _terminate_process(demo_proc)
            _terminate_process(api_proc)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python demo-app/run_demo_env.py",
        description="Inicia o ambiente integrado do AppHardener e do demo-app em 127.0.0.1.",
    )
    parser.add_argument(
        "--mode",
        choices=("vulnerable", "hardened"),
        default="vulnerable",
        help="Modo da aplicação-alvo demo-app (padrão: vulnerable).",
    )
    parser.add_argument(
        "--db",
        choices=("example", "fresh"),
        default="example",
        help="Banco SQLite inicial: 'example' (cópia de demo-app/example.db) ou 'fresh' (vazio).",
    )
    parser.add_argument(
        "--api-port",
        type=int,
        default=DEFAULT_API_PORT,
        help=f"Porta local do AppHardener em 127.0.0.1 (padrão: {DEFAULT_API_PORT}).",
    )
    parser.add_argument(
        "--demo-port",
        type=int,
        default=DEFAULT_DEMO_PORT,
        help=f"Porta local do demo-app em 127.0.0.1 (padrão: {DEFAULT_DEMO_PORT}).",
    )
    parser.add_argument(
        "--in-place",
        action="store_true",
        help="Usa demo-app/example.db diretamente em vez de uma cópia temporária (apenas com --db example).",
    )
    parser.add_argument(
        "--check-only",
        action="store_true",
        help="Sobe ambos os serviços, valida disponibilidade e cabeçalhos de segurança e encerra.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return run_demo_environment(
        mode=args.mode,
        db_mode=args.db,
        api_port=args.api_port,
        demo_port=args.demo_port,
        in_place=args.in_place,
        check_only=args.check_only,
    )


if __name__ == "__main__":
    raise SystemExit(main())
