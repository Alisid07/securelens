"""Offline implementation of the scanner's optional LLM capabilities."""

from securelens.scanner import MockLLMClient as _ScannerMockLLMClient


class MockLLMClient(_ScannerMockLLMClient):
    """Deterministic offline summary and uncertainty-only verification provider."""
