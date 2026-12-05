"""Módulo scanner (P4): verificações passivas de segurança em URLs cadastradas."""

from scanner.checks import (
    ALL_PASSIVE_PROBE_PATHS,
    CONTRACT_ANSWER_FIELDS,
    PASSIVE_CHECKS,
    ParsedCookie,
    parse_set_cookie,
)
from scanner.exceptions import ScannerError, ScannerRequestError
from scanner.http_client import (
    BASELINE_NOT_FOUND_PATH,
    DEFAULT_TIMEOUT,
    ETHICAL_USE_NOTICE,
    MAX_BODY_BYTES,
    MAX_REDIRECTS,
    FetchResult,
    ProbeResponse,
    fetch_probe,
    fetch_target,
    fetch_target_with_probes,
    validate_target_url,
)
from scanner.runner import run_checks

__all__ = [
    "ALL_PASSIVE_PROBE_PATHS",
    "BASELINE_NOT_FOUND_PATH",
    "CONTRACT_ANSWER_FIELDS",
    "DEFAULT_TIMEOUT",
    "ETHICAL_USE_NOTICE",
    "FetchResult",
    "MAX_BODY_BYTES",
    "MAX_REDIRECTS",
    "PASSIVE_CHECKS",
    "ParsedCookie",
    "ProbeResponse",
    "ScannerError",
    "ScannerRequestError",
    "fetch_probe",
    "fetch_target",
    "fetch_target_with_probes",
    "parse_set_cookie",
    "run_checks",
    "validate_target_url",
]
