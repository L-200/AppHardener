"""Interface de linha de comando para execução isolada do scanner passivo (P4)."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence

from scanner.exceptions import ScannerError
from scanner.http_client import DEFAULT_TIMEOUT, ETHICAL_USE_NOTICE
from scanner.runner import run_checks


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m scanner",
        description=(
            "AppHardener — Scanner passivo de headers de segurança, cookies, "
            "banner de servidor, redirecionamento HTTPS, caminhos sensíveis, "
            "painéis/docs expostos e vazamento em páginas de erro."
        ),
    )
    parser.add_argument(
        "url",
        help="URL alvo HTTP/HTTPS própria ou explicitamente autorizada (ex.: http://127.0.0.1:8001).",
    )
    parser.add_argument(
        "--app-id",
        type=int,
        default=None,
        help="Identificador opcional da aplicação para preencher o campo app_id do contrato.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        help=f"Timeout da requisição HTTP em segundos (padrão: {DEFAULT_TIMEOUT}).",
    )
    parser.add_argument(
        "--insecure",
        action="store_true",
        help="Desabilita verificação de certificado TLS (use apenas em laboratórios locais).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    print(ETHICAL_USE_NOTICE, file=sys.stderr)

    try:
        results = run_checks(
            args.url,
            app_id=args.app_id,
            timeout=args.timeout,
            verify_tls=not args.insecure,
        )
    except (ValueError, ScannerError) as exc:
        print(f"Erro ao executar verificação passiva: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(results, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
