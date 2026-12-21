class SecureLensError(Exception):
    """Base exception for all SecureLens errors."""


class FileTooLargeError(SecureLensError):
    def __init__(self, path: str, size: int, limit: int) -> None:
        self.path = path
        self.size = size
        self.limit = limit
        super().__init__(
            f"File '{path}' ({size:,} bytes) exceeds the {limit:,}-byte scan limit."
        )



class LLMTimeoutError(SecureLensError):
    def __init__(self, provider: str, timeout: int) -> None:
        self.provider = provider
        self.timeout = timeout
        super().__init__(
            f"LLM provider '{provider}' did not respond within {timeout} seconds."
        )


class LLMProviderError(SecureLensError):
    def __init__(self, provider: str) -> None:
        self.provider = provider
        super().__init__(f"LLM provider '{provider}' request failed.")


class LLMVerificationError(SecureLensError):
    """Raised when an LLM verification response is invalid or incomplete."""
