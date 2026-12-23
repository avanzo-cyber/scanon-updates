"""
The single gate every bundle passes, whichever route it arrived by.

One function, four checks, in this order. The order is not cosmetic: each check
is cheap relative to the one after it, and none of them is allowed to be skipped
by a route that thinks it knows better.

    1. signature      Ed25519 over the canonical manifest, against a key
                      compiled into this build. Nothing else is looked at until
                      this passes: an unsigned archive's contents are an
                      attacker's choice, including the numbers checks 3 and 4
                      would read.
    2. payload        SHA-256 of indicators.sqlite and rules.yar against the
                      manifest. The signature covers the manifest; this is what
                      extends it over the corpus.
    3. anti-rollback  sequence must be strictly greater than the highest ever
                      installed. A genuinely-signed *old* bundle is a real
                      attack: keep a copy from before a family was added, serve
                      it, and the kiosk goes blind to that family while
                      reporting a valid signature and a healthy status line.
    4. compatibility  min_kiosk_version must not exceed this build, or an older
                      kiosk would misread a corpus built for a newer schema.

Why a hostile archive is never extracted to its destination
-----------------------------------------------------------
Verification happens on bytes read into memory under the caps in
`bundle.read_archive`, and on a staging directory that is not the live one. The
live corpus is only ever reached by an atomic rename of an already-verified
staging directory, so a bundle that fails any check has never been visible to
the scanner -- not even briefly, and not even if the process dies mid-update.
"""

import json
import logging
import os
import shutil
import tempfile
from dataclasses import dataclass
from typing import Optional, Sequence

from desktop.threat_intel import bundle as bundle_mod
from desktop.threat_intel import signing

logger = logging.getLogger(__name__)

#: This kiosk build's version, compared against a bundle's min_kiosk_version.
KIOSK_VERSION = "3.0.0"


@dataclass
class VerifiedBundle:
    """An archive that passed every check, staged and ready to install."""

    manifest: bundle_mod.Manifest
    #: Directory holding the extracted, verified payload. The caller owns it
    #: and must either install it or call `discard()`.
    staging_dir: str
    #: Which trusted vendor key verified the signature, for the audit record.
    signed_by: str
    #: Where the archive came from, for the audit record.
    source: str = ""

    def discard(self) -> None:
        shutil.rmtree(self.staging_dir, ignore_errors=True)


def verify_archive(archive_path: str, *, installed_sequence: int = -1,
                   staging_root: Optional[str] = None,
                   trusted_keys: Optional[Sequence[str]] = None,
                   kiosk_version: str = KIOSK_VERSION,
                   source: str = "") -> VerifiedBundle:
    """Verify a bundle archive. Raises BundleError with an operator-readable
    reason on any failure, and leaves nothing behind when it does.

    `installed_sequence` is the highest sequence ever installed on this kiosk
    -- not the currently active one. Those differ after a rollback, and using
    the active one would let an attacker roll back, then replay the bundle that
    was rolled back *from*, defeating the point of rolling back.
    """
    if not os.path.isfile(archive_path):
        raise bundle_mod.BundleError(f"no bundle archive at {archive_path}")

    members = bundle_mod.read_archive(archive_path)

    try:
        manifest = bundle_mod.Manifest.from_dict(
            json.loads(members[bundle_mod.MANIFEST_NAME].decode("utf-8")))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise bundle_mod.BundleError(f"{bundle_mod.MANIFEST_NAME} is not "
                                     f"valid JSON: {exc}")

    # 1. Signature first. Everything below reads numbers out of the manifest,
    #    and until this passes those numbers are an attacker's choice.
    signed_by = signing.verify_manifest(
        manifest, members.get(bundle_mod.SIGNATURE_NAME, b""),
        trusted_keys=trusted_keys)

    if manifest.bundle_format not in bundle_mod.READABLE_FORMATS:
        raise bundle_mod.BundleError(
            f"unsupported bundle_format {manifest.bundle_format!r}")

    # 3. Anti-rollback, before extracting: refusing a replayed bundle should
    #    not cost a 200 MB write.
    if manifest.sequence <= installed_sequence:
        raise bundle_mod.BundleError(
            f"this bundle's sequence ({manifest.sequence}) is not newer than "
            f"what this kiosk has already installed ({installed_sequence}). "
            f"Refusing it: a correctly signed but older bundle would remove "
            f"detections this kiosk already has.")

    # 4. Compatibility.
    if (bundle_mod.parse_version(manifest.min_kiosk_version)
            > bundle_mod.parse_version(kiosk_version)):
        raise bundle_mod.BundleError(
            f"this bundle needs kiosk version {manifest.min_kiosk_version} or "
            f"newer; this kiosk is {kiosk_version}. Update the software first.")

    # 2. Payload digests, against a staging directory that is not the live one.
    staging = tempfile.mkdtemp(prefix="scanon_bundle_",
                               dir=staging_root or None)
    try:
        for name, data in members.items():
            if name == bundle_mod.SIGNATURE_NAME:
                with open(os.path.join(staging, name), "wb") as fh:
                    fh.write(data)
                continue
            mode = "wb"
            with open(os.path.join(staging, name), mode) as fh:
                fh.write(data)

        bundle_mod.verify_payload_files(manifest, staging)

        # Opened once here, before anything is installed: a corpus that is
        # correctly signed and correctly hashed but is not a readable SQLite
        # database would otherwise be discovered by the scanner, mid-scan,
        # after the swap.
        probe = bundle_mod.open_directory(staging)
        probe.close()
    except Exception:
        shutil.rmtree(staging, ignore_errors=True)
        raise

    logger.info("Bundle sequence %d verified (signed by %s)",
                manifest.sequence, signing.fingerprint(signed_by))
    return VerifiedBundle(manifest=manifest, staging_dir=staging,
                          signed_by=signed_by, source=source or archive_path)
