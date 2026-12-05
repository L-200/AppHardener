"""Orquestrador principal das verificações passivas do módulo scanner (P4)."""

from __future__ import annotations

from typing import Any

import httpx

from scanner.checks import ALL_PASSIVE_PROBE_PATHS, PASSIVE_CHECKS
from scanner.http_client import (
    DEFAULT_TIMEOUT,
    MAX_REDIRECTS,
    fetch_target_with_probes,
)


def run_checks(
    url: str,
    *,
    app_id: int | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    max_redirects: int = MAX_REDIRECTS,
    client: httpx.Client | None = None,
    verify_tls: bool = True,
) -> list[dict[str, Any]]:
    """Executa verificações passivas na URL alvo e retorna respostas no formato contracts/answers.json.

    Parâmetros:
        url: URL HTTP ou HTTPS cadastrada pelo usuário (apenas alvos próprios ou autorizados).
        app_id: Identificador opcional da aplicação cadastrada no backend (padrão: ``None``).
        timeout: Tempo limite em segundos por requisição HTTP passiva.
        max_redirects: Número máximo de redirecionamentos seguidos na requisição inicial.
        client: Cliente ``httpx.Client`` opcional (útil para testes isolados ou reutilização).
        verify_tls: Validação de certificado TLS em conexões HTTPS (padrão: ``True``).

    Retorno:
        Lista de dicionários no formato ``Answer`` do contrato (``app_id``, ``item_id``,
        ``resposta``, ``origem="scanner"``, ``evidencia``).
    """
    fetch_result = fetch_target_with_probes(
        url,
        probe_paths=ALL_PASSIVE_PROBE_PATHS,
        timeout=timeout,
        max_redirects=max_redirects,
        client=client,
        verify_tls=verify_tls,
    )
    return [check(fetch_result, app_id=app_id) for check in PASSIVE_CHECKS]
