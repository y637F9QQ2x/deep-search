"""Search engine of Deep Search.

Pure Python (standard library only); nothing in this package imports
``binaryninja``, so it can be used and tested on its own.
"""

from .errors import DeepSearchError, ParseError
from .matcher import Match, Pattern
from .pattern import compile_pattern
from .scanner import ScanResult, chunked_scan, scan
from .text_search import search_il_text

__all__ = [
    "DeepSearchError",
    "Match",
    "ParseError",
    "Pattern",
    "ScanResult",
    "chunked_scan",
    "compile_pattern",
    "scan",
    "search_il_text",
]
