"""FlagGate — zero-dependency offline verifier for LLM-hallucinated CLI flags."""

from .verifier import verify_command, verify_commands, verify_markdown

__version__ = "0.1.0"
__all__ = ["__version__", "verify_command", "verify_commands", "verify_markdown"]
