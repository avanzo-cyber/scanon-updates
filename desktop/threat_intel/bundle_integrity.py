"""
The indicator bundle's integrity anchor.

The builder computes a digest over the bundle's indicators and writes it into
the bundle as `content_sha256`. Nothing verified it on load, so a corrupted
half-written file, a truncated copy, or an edited one loaded silently and the
kiosk carried on scanning with whatever detection data happened to survive.

Both sides now share this module, so the digest the builder writes and the
digest the kiosk checks cannot drift apart. That was the real risk of having
the computation written out twice: a change to one copy turns every bundle in
the field into a verification failure, or -- worse -- turns verification into a
formality that always passes.

What is covered, and what deliberately is not
---------------------------------------------
`SIGNED_KEYS` is the detection data: the app records and every index used to
match against them. `built_at` is excluded on purpose, so rebuilding an
unchanged corpus yields the same digest and the kiosk can tell "no new data"
from "new data". `version`, `counts` and `attribution` are descriptions of the
covered data rather than data themselves.

Integrity is not authenticity
-----------------------------
A digest stored inside the file it describes proves the file is internally
consistent -- it catches truncation, corruption and careless editing. It does
not prove who made it: anyone who edits the indicators can recompute the digest.
Authenticity needs a signature over this digest, made with a key the kiosk does
not hold. That is Workstream A2/A3; this module is the layer that signature will
verify, which is why the digest is factored out here rather than inlined.
"""

import hashlib
import json
from typing import Any, Dict, Tuple

#: Bundle keys covered by the content digest, in the order the builder used.
#: Changing this set invalidates every bundle in the field, so it is versioned
#: by `bundle_format` rather than edited in place.
SIGNED_KEYS = (
    "apps",
    "by_apk_sha256",
    "by_certificate_sha1",
    "by_package",
    "by_certificate_org",
    "certificate_cname_patterns",
    "yara_rules",
)

#: Bundle formats this build understands.
SUPPORTED_FORMATS = (1,)


def content_digest(bundle: Dict[str, Any]) -> str:
    """The SHA-256 over a bundle's detection data.

    Canonical JSON -- sorted keys, no whitespace -- so the digest depends on the
    data and not on how it happened to be serialised.

    Raises KeyError if a covered key is absent. A bundle missing one is not a
    bundle whose digest merely differs; it is malformed, and `verify` reports it
    as such rather than computing a digest over a substitute value.
    """
    payload = json.dumps(
        {key: bundle[key] for key in SIGNED_KEYS},
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    return hashlib.sha256(payload).hexdigest()


def verify(bundle: Dict[str, Any]) -> Tuple[bool, str]:
    """Check a loaded bundle's format and content digest.

    Returns (ok, reason). `reason` is empty when ok, and otherwise is written
    for an operator reading a log or a status line, not for a developer.
    """
    if not isinstance(bundle, dict):
        return False, "bundle is not an object"

    fmt = bundle.get("bundle_format")
    if fmt not in SUPPORTED_FORMATS:
        return False, f"unsupported bundle_format {fmt!r}"

    declared = bundle.get("content_sha256")
    if not declared or not isinstance(declared, str):
        return False, "bundle declares no content_sha256"

    try:
        actual = content_digest(bundle)
    except KeyError as exc:
        return False, f"bundle is missing required section {exc.args[0]!r}"
    except (TypeError, ValueError) as exc:
        return False, f"bundle contents are not serialisable: {exc}"

    if actual != declared:
        # Both digests, short form: an operator comparing two kiosks needs to
        # see that they differ, not to read two 64-character strings.
        return False, (f"content digest mismatch (declared {declared[:12]}, "
                       f"computed {actual[:12]}) -- the bundle is corrupt or "
                       f"was modified after it was built")

    return True, ""
