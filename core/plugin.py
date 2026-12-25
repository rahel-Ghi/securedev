from abc import ABC, abstractmethod

from core.finding import Finding


class Scanner(ABC):
    name: str

    def __init__(self, options: dict | None = None):
        # Optional settings from the config file (for example Semgrep rulesets)
        self.options = options or {}

    @abstractmethod
    def run(self, target: str) -> str:
        """Run the tool and return its raw output."""

    @abstractmethod
    def parse(self, raw: str) -> list[Finding]:
        """Convert raw tool output into common findings."""


class ScannerError(Exception):
    """Raised when a scanner fails or times out."""
