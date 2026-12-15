"""Public perimeter exports for ``conduit.firefox`` snapshot & ``mozLz40`` connector."""

from conduit.firefox.connector import (
    BoundedFirefoxQueryLimit,
    FirefoxArtifactKind,
    FirefoxConnector,
    FirefoxContextRecord,
    FirefoxJsonMap,
    FirefoxJsonValue,
    resolve_firefox_profile_dir,
)
from conduit.firefox.mozlz4 import (
    MOZLZ4_MAGIC,
    BoundedMozLz4InputBytes,
    BoundedMozLz4OutputBytes,
    decompress_mozlz4_bytes,
)

__all__ = (
    "MOZLZ4_MAGIC",
    "BoundedFirefoxQueryLimit",
    "BoundedMozLz4InputBytes",
    "BoundedMozLz4OutputBytes",
    "FirefoxArtifactKind",
    "FirefoxConnector",
    "FirefoxContextRecord",
    "FirefoxJsonMap",
    "FirefoxJsonValue",
    "decompress_mozlz4_bytes",
    "resolve_firefox_profile_dir",
)
