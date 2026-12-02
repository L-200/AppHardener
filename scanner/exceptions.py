"""Exceções específicas do módulo scanner (P4)."""

from __future__ import annotations


class ScannerError(RuntimeError):
    """Exceção base para erros do scanner passivo."""


class ScannerRequestError(ScannerError):
    """Erro de rede, timeout, TLS ou redirecionamento durante requisição passiva."""
