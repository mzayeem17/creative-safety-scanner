"""Creative safety scanner. OpenAds by Zayeem."""

from creative_safety_scanner.analyze import analyze
from creative_safety_scanner.blocklist import BlockList, build_block_list, format_block_list
from creative_safety_scanner.models import Finding, Report, Trace
from creative_safety_scanner.sandbox import SandboxError
from creative_safety_scanner.scan import Creative, load_creative, scan, scan_async
from creative_safety_scanner.static import scan_source
from creative_safety_scanner.threats import ThreatChecker, ThreatList, parse_list

__version__ = "0.1.0"

__all__ = [
    "BlockList",
    "Creative",
    "Finding",
    "Report",
    "SandboxError",
    "ThreatChecker",
    "ThreatList",
    "Trace",
    "__version__",
    "analyze",
    "build_block_list",
    "format_block_list",
    "load_creative",
    "parse_list",
    "scan",
    "scan_async",
    "scan_source",
]
