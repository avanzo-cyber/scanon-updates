"""
The weekly update channel: a small index that says which signed bundle is the
newest, and the check that installs it when it is newer than what this kiosk
has.

The index (`latest.json`, published next to the bundle) carries no trust: a
bundle is accepted only if its signature verifies against a key compiled into
this build and its sequence is above everything installed before
(`verify.verify_archive`). A tampered index can at most withhold an update,
which the staff screen shows as the data's age.

The request carries nothing about the kiosk: a plain GET of a public file, the
same for every shop. No customer data is open while it runs (UpdateManager
refuses during a session).
"""

import json
import re
import urllib.parse
import urllib.request
from typing import Optional

INDEX_FORMAT = "scanon-update-index/1"
#: Where SCANON's weekly index is published. "" switches online updates off.
DEFAULT_INDEX_URL = "https://raw.githubusercontent.com/avanzo-cyber/scanon-updates/data/latest.json"
MAX_INDEX_BYTES = 64 * 1024
FETCH_TIMEOUT_S = 30
#: Threat data older than this is flagged to staff.
STALE_DAYS = 21

_ARCHIVE_NAME = re.compile(r"^[A-Za-z0-9._-]{1,120}\.scanonbundle$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


class IndexError_(Exception):
    """The index could not be read or is not one this build understands."""


def make_index(sequence: int, version: str, built_at: str, archive: str, sha256: str,
               size: int, counts: Optional[dict] = None) -> dict:
    """The index the publisher writes (tools/publish_update.py)."""
    return {"format": INDEX_FORMAT, "sequence": int(sequence), "version": version,
            "built_at": built_at, "archive": archive, "sha256": sha256,
            "size": int(size), "counts": dict(counts or {})}


def parse_index(text: str) -> dict:
    try:
        raw = json.loads(text)
    except ValueError as exc:
        raise IndexError_(f"the update index is not valid JSON: {exc}")
    if not isinstance(raw, dict) or raw.get("format") != INDEX_FORMAT:
        raise IndexError_("the update index is not in a format this build reads")
    sequence, archive = raw.get("sequence"), raw.get("archive")
    if not isinstance(sequence, int) or isinstance(sequence, bool) or sequence <= 0:
        raise IndexError_("the update index has no valid sequence number")
    if not isinstance(archive, str) or not _ARCHIVE_NAME.match(archive):
        raise IndexError_("the update index names no valid bundle file")
    sha = raw.get("sha256")
    if sha is not None and (not isinstance(sha, str) or not _SHA256.match(sha)):
        raise IndexError_("the update index has a malformed checksum")
    return raw


def fetch_index(url: str, opener=None) -> dict:
    """GET the index. https only; size-bounded."""
    if not (url or "").lower().startswith("https://"):
        raise IndexError_("the update index URL must be https://")
    request = urllib.request.Request(url, headers={"User-Agent": "SCANON",
                                                   "Cache-Control": "no-cache"})
    try:
        with (opener or urllib.request.urlopen)(request, timeout=FETCH_TIMEOUT_S) as response:
            status = getattr(response, "status", 200)
            if status != 200:
                raise IndexError_(f"the update server returned HTTP {status}")
            data = response.read(MAX_INDEX_BYTES + 1)
    except IndexError_:
        raise
    except Exception as exc:
        raise IndexError_(f"could not reach the update server: {exc}")
    if len(data) > MAX_INDEX_BYTES:
        raise IndexError_("the update index is larger than expected")
    return parse_index(data.decode("utf-8", errors="replace"))


def archive_url(index_url: str, index: dict) -> str:
    """The bundle's address: a file name beside the index, never elsewhere."""
    return urllib.parse.urljoin(index_url, index["archive"])


def check_and_install(manager, index_url: str, current_sequence: int = 0,
                      opener=None) -> dict:
    """Install the published bundle if it is newer. Never raises.

    `current_sequence`: the newest data this kiosk has (shipped or installed).
    Returns {"status": "installed" | "current" | "blocked" | "failed",
    "message", "sequence"}.
    """
    blocked = manager.blocked_reason()
    if blocked:
        return {"status": "blocked", "message": blocked, "sequence": None}
    try:
        index = fetch_index(index_url, opener)
    except IndexError_ as exc:
        return {"status": "failed", "message": str(exc)[:300], "sequence": None}
    have = max(int(current_sequence or 0), int(manager.store.highest_installed or 0))
    if index["sequence"] <= have:
        return {"status": "current", "message": "Threat data is up to date.",
                "sequence": index["sequence"]}
    result = manager.install_from_url(archive_url(index_url, index))
    if result.ok:
        return {"status": "installed" if result.changed else "current",
                "message": result.reason or "Threat data updated.",
                "sequence": result.sequence}
    return {"status": "failed", "message": (result.reason or "")[:300],
            "sequence": None}
