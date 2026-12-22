from importlib.metadata import PackageNotFoundError, version

from snafflemap.filters import FilterChain
from snafflemap.input import ParseError, parse, parse_iter
from snafflemap.merge import merge
from snafflemap.models import (
    DirResult,
    FileResult,
    Finding,
    ResultSet,
    RunInfo,
    Severity,
    ShareResult,
    Source,
)
from snafflemap.query import Query, QueryError
from snafflemap.query import parse as parse_query

try:
    __version__ = version("snafflemap")
except PackageNotFoundError:  # running from a source tree that is not installed
    __version__ = "0+unknown"

__all__ = [
    "DirResult",
    "FileResult",
    "FilterChain",
    "Finding",
    "ParseError",
    "Query",
    "QueryError",
    "ResultSet",
    "RunInfo",
    "Severity",
    "ShareResult",
    "Source",
    "merge",
    "parse",
    "parse_iter",
    "parse_query",
]
