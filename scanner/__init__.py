"""Módulo scanner (P4): verificações passivas de segurança em URLs cadastradas."""

from scanner.checks import CONTRACT_ANSWER_FIELDS, PASSIVE_CHECKS, ParsedCookie, parse_set_cookie
from scanner.exceptions import ScannerError, ScannerRequestError
from scanner.http_client import (
    DEFAULT_TIMEOUT,
    ETHICAL_USE_NOTICE,
    MAX_REDIRECTS,
    FetchResult,
    fetch_target,
    validate_target_url,
)
from scanner.runner import run_checks

__all__ = [
    "CONTRACT_ANSWER_FIELDS",
    "DEFAULT_TIMEOUT",
    "ETHICAL_USE_NOTICE",
    "FetchResult",
    "MAX_REDIRECTS",
    "PASSIVE_CHECKS",
    "ParsedCookie",
    "ScannerError",
    "ScannerRequestError",
    "fetch_target",
    "parse_set_cookie",
    "run_checks",
    "validate_target_url",
]
