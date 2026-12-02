"""Cliente HTTP passivo e validação de URL alvo do módulo scanner (P4)."""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit

import httpx

from scanner.exceptions import ScannerRequestError

ETHICAL_USE_NOTICE = (
    "Aviso de uso ético: execute verificações passivas apenas em sistemas próprios, "
    "locais ou para os quais haja autorização explícita de teste."
)

DEFAULT_TIMEOUT = 5.0
MAX_REDIRECTS = 5
USER_AGENT = "AppHardener-PassiveScanner/0.1 (authorized-use-only)"

ALLOWED_SCHEMES: frozenset[str] = frozenset({"http", "https"})
REDIRECT_STATUS_CODES: frozenset[int] = frozenset({301, 302, 303, 307, 308})


@dataclass(frozen=True)
class FetchResult:
    """Resultado consolidado de uma consulta HTTP passiva ao alvo."""

    initial_url: str
    final_url: str
    request_path: str
    status_code: int
    headers: httpx.Headers
    set_cookie_headers: tuple[str, ...]
    redirect_chain: tuple[tuple[str, int, str], ...]
    redirected_to_https: bool


def validate_target_url(url: str) -> str:
    """Valida e normaliza a URL alvo garantindo esquema HTTP/HTTPS válido."""
    if not isinstance(url, str):
        raise ValueError("A URL alvo deve ser uma string.")

    cleaned = url.strip()
    if not cleaned:
        raise ValueError("A URL alvo não pode ser vazia.")

    if any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
        raise ValueError("A URL alvo contém espaços ou caracteres de controle inválidos.")

    parsed = urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise ValueError(
            f"Esquema de URL não suportado: '{parsed.scheme or 'ausente'}'. "
            "Use apenas 'http://' ou 'https://'."
        )

    if not parsed.hostname:
        raise ValueError("A URL alvo deve conter um host válido.")

    try:
        _ = parsed.port
    except ValueError as exc:
        raise ValueError("A URL alvo contém uma porta inválida.") from exc

    return cleaned


def _extract_request_path(url: str) -> str:
    parsed = urlsplit(url)
    path = parsed.path or "/"
    if parsed.query:
        return f"{path}?{parsed.query}"
    return path


def _perform_passive_fetch(
    client: httpx.Client,
    initial_url: str,
    *,
    max_redirects: int,
) -> FetchResult:
    current_url = initial_url
    initial_scheme = urlsplit(initial_url).scheme.lower()
    redirect_chain: list[tuple[str, int, str]] = []
    collected_cookies: list[str] = []
    redirected_to_https = False

    for hop in range(max_redirects + 1):
        try:
            with client.stream(
                "GET",
                current_url,
                headers={"User-Agent": USER_AGENT},
                follow_redirects=False,
            ) as response:
                status_code = response.status_code
                headers = httpx.Headers(response.headers.raw)
        except httpx.HTTPError as exc:
            raise ScannerRequestError(
                f"Falha ao consultar '{current_url}': {exc}"
            ) from exc

        for cookie_header in headers.get_list("set-cookie"):
            if cookie_header not in collected_cookies:
                collected_cookies.append(cookie_header)

        location = headers.get("location")
        if status_code in REDIRECT_STATUS_CODES and location:
            if hop >= max_redirects:
                raise ScannerRequestError(
                    f"Limite máximo de redirecionamentos ({max_redirects}) excedido ao consultar '{initial_url}'."
                )

            next_url = urljoin(current_url, location.strip())
            try:
                next_url = validate_target_url(next_url)
            except ValueError as exc:
                raise ScannerRequestError(
                    f"Redirecionamento para URL inválida ou não permitida: '{location}'."
                ) from exc

            redirect_chain.append((current_url, status_code, next_url))
            if initial_scheme == "http" and urlsplit(next_url).scheme.lower() == "https":
                redirected_to_https = True

            current_url = next_url
            continue

        return FetchResult(
            initial_url=initial_url,
            final_url=current_url,
            request_path=_extract_request_path(current_url),
            status_code=status_code,
            headers=headers,
            set_cookie_headers=tuple(collected_cookies),
            redirect_chain=tuple(redirect_chain),
            redirected_to_https=redirected_to_https,
        )

    raise ScannerRequestError(
        f"Não foi possível concluir a consulta passiva para '{initial_url}'."
    )


def fetch_target(
    url: str,
    *,
    timeout: float = DEFAULT_TIMEOUT,
    max_redirects: int = MAX_REDIRECTS,
    client: httpx.Client | None = None,
    verify_tls: bool = True,
) -> FetchResult:
    """Executa uma requisição GET passiva controlada para coleta de headers e cookies."""
    normalized_url = validate_target_url(url)

    if timeout <= 0:
        raise ValueError("O parâmetro 'timeout' deve ser maior que zero.")
    if max_redirects < 0:
        raise ValueError("O parâmetro 'max_redirects' deve ser maior ou igual a zero.")

    if client is not None:
        return _perform_passive_fetch(
            client,
            normalized_url,
            max_redirects=max_redirects,
        )

    with httpx.Client(
        timeout=httpx.Timeout(timeout),
        verify=verify_tls,
        follow_redirects=False,
    ) as managed_client:
        return _perform_passive_fetch(
            managed_client,
            normalized_url,
            max_redirects=max_redirects,
        )
