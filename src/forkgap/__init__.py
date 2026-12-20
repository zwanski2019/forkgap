"""forkgap: find where a security fix never arrived."""

from .scan import Report, Result, build_signatures, scan, scan_local
from .signature import FileSignature, parse_patch
from .sources import Fix, lookup

__version__ = "0.2.0"
__all__ = [
    "FileSignature",
    "Fix",
    "Report",
    "Result",
    "build_signatures",
    "lookup",
    "parse_patch",
    "scan",
    "scan_local",
]
