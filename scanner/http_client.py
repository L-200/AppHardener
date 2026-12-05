"""Cliente HTTP passivo e validação de URL alvo do módulo scanner (P4)."""

from __future__ import annotations

from collections.abc import Sequence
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
MAX_BODY_BYTES = 65536
BASELINE_NOT_FOUND_PATH = "/__apphardener_not_found_probe__"
USER_AGENT = "AppHardener-PassiveScanner/0.1 (authorized-use-only)"

ALLOWED_SCHEMES: frozenset[str] = frozenset({"http", "https"})
REDIRECT_STATUS_CODES: frozenset[int] = frozenset({301, 302, 303, 307, 308})


@dataclass(frozen=True)
class ProbeResponse:
    """Resposta de uma sonda HTTP passiva pontual em caminho específico."""

    path: str
    url: str
    status_code: int
    content_type: str
    body: str
    location: str | None = None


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
    body: str = ""
    not_found_probe: ProbeResponse | None = None
    path_probes: tuple[ProbeResponse, ...] = ()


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


def _read_bounded_body(response: httpx.Response, max_bytes: int = MAX_BODY_BYTES) -> str:
    chunks: list[bytes] = []
    total = 0
    for chunk in response.iter_bytes():
        if not chunk:
            continue
        remaining = max_bytes - total
        if remaining <= 0:
            break
        if len(chunk) > remaining:
            chunks.append(chunk[:remaining])
            total += remaining
            break
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks).decode("utf-8", errors="replace")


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
                location = headers.get("location")
                is_redirect = status_code in REDIRECT_STATUS_CODES and bool(location)
                body = "" if is_redirect else _read_bounded_body(response, MAX_BODY_BYTES)
        except httpx.HTTPError as exc:
            raise ScannerRequestError(
                f"Falha ao consultar '{current_url}': {exc}"
            ) from exc

        for cookie_header in headers.get_list("set-cookie"):
            if cookie_header not in collected_cookies:
                collected_cookies.append(cookie_header)

        if is_redirect and location:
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
            body=body,
        )

    raise ScannerRequestError(
        f"Não foi possível concluir a consulta passiva para '{initial_url}'."
    )


def fetch_probe(client: httpx.Client, base_url: str, path: str) -> ProbeResponse:
    """Executa uma única requisição GET passiva em um caminho específico sem seguir redirecionamentos."""
    parsed = urlsplit(base_url)
    root_url = f"{parsed.scheme}://{parsed.netloc}"
    normalized_path = path if path.startswith("/") else f"/{path}"
    probe_url = urljoin(root_url, normalized_path)

    try:
        with client.stream(
            "GET",
            probe_url,
            headers={"User-Agent": USER_AGENT},
            follow_redirects=False,
        ) as response:
            return ProbeResponse(
                path=normalized_path,
                url=probe_url,
                status_code=response.status_code,
                content_type=response.headers.get("content-type", ""),
                body=_read_bounded_body(response, MAX_BODY_BYTES),
                location=response.headers.get("location"),
            )
    except httpx.HTTPError:
        return ProbeResponse(
            path=normalized_path,
            url=probe_url,
            status_code=0,
            content_type="",
            body="",
            location=None,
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


def fetch_target_with_probes(
    url: str,
    *,
    probe_paths: Sequence[str] = (),
    timeout: float = DEFAULT_TIMEOUT,
    max_redirects: int = MAX_REDIRECTS,
    client: httpx.Client | None = None,
    verify_tls: bool = True,
) -> FetchResult:
    """Executa consulta inicial, sonda baseline de rota inexistente e sondas passivas pontuais."""
    normalized_url = validate_target_url(url)

    if timeout <= 0:
        raise ValueError("O parâmetro 'timeout' deve ser maior que zero.")
    if max_redirects < 0:
        raise ValueError("O parâmetro 'max_redirects' deve ser maior ou igual a zero.")

    def _run_all(active_client: httpx.Client) -> FetchResult:
        base_result = _perform_passive_fetch(
            active_client,
            normalized_url,
            max_redirects=max_redirects,
        )
        not_found_probe = fetch_probe(
            active_client,
            base_result.final_url,
            BASELINE_NOT_FOUND_PATH,
        )
        probes = tuple(
            fetch_probe(active_client, base_result.final_url, path)
            for path in probe_paths
        )
        return FetchResult(
            initial_url=base_result.initial_url,
            final_url=base_result.final_url,
            request_path=base_result.request_path,
            status_code=base_result.status_code,
            headers=base_result.headers,
            set_cookie_headers=base_result.set_cookie_headers,
            redirect_chain=base_result.redirect_chain,
            redirected_to_https=base_result.redirected_to_https,
            body=base_result.body,
            not_found_probe=not_found_probe,
            path_probes=probes,
        )

    if client is not None:
        return _run_all(client)

    with httpx.Client(
        timeout=httpx.Timeout(timeout),
        verify=verify_tls,
        follow_redirects=False,
    ) as managed_client:
        return _run_all(managed_client)
