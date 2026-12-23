"""
Check a published folder exactly as a tablet would before it goes out: the
index parses, it names the bundle beside it, the checksum matches, and the
bundle's signature verifies against a key the apps trust (signing.py).

    python tools/verify_published.py <folder>
"""

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from desktop.threat_intel import bundle as bundle_mod  # noqa: E402
from desktop.updates import channel  # noqa: E402
from desktop.updates.verify import verify_archive  # noqa: E402


def main(folder: str) -> int:
    with open(os.path.join(folder, "latest.json"), encoding="utf-8") as fh:
        index = channel.parse_index(fh.read())
    archive = os.path.join(folder, index["archive"])
    digest = bundle_mod.file_digest(archive)
    if digest != index["sha256"]:
        raise SystemExit(f"checksum mismatch: index {index['sha256']}, file {digest}")
    verified = verify_archive(archive)
    try:
        if verified.manifest.sequence != index["sequence"]:
            raise SystemExit("the index and the bundle disagree on the sequence")
        print(f"OK: {index['archive']} sequence {index['sequence']}, signed by a trusted key, "
              f"{verified.manifest.counts.get('apk_sha256', 0):,} app fingerprints")
    finally:
        verified.discard()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
