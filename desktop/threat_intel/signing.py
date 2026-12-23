"""
Who signed a bundle, and why the kiosk cannot.

There are two Ed25519 keypairs in this product and confusing them would undo
both:

  * **The kiosk identity** (`desktop/session/certificate.py`) signs erasure
    certificates. Its private half lives on every kiosk, because a kiosk has to
    be able to sign its own statements about what it deleted.
  * **The vendor key**, here, signs indicator bundles. Its private half must
    never be on a kiosk. A kiosk only ever *verifies*.

That asymmetry is the whole point. A retailer's kiosk sits on a shop floor, is
handled by staff, and will eventually be stolen or imaged. If it held the key
that authenticates detection data, whoever took it could sign a corpus with any
app removed from it and feed that to the rest of the fleet -- a malware author's
ideal position. So the verification key is compiled into the build (public,
harmless if copied) and the signing key lives offline, on the vendor side,
ideally in an HSM or on an air-gapped machine.

Trust anchors, not a trust store
--------------------------------
`TRUSTED_VENDOR_KEYS` is a tuple in source, baked into the binary. It is
deliberately not a file the kiosk reads, because a key the kiosk could be told
to trust is a key an attacker with filesystem access could add. Rotating it is a
software update, which is the correct weight for "change who can authorise
detection data".

Several keys are allowed at once so a rotation can overlap: publish the new key
in a build, start signing with it, retire the old one a release later. Without
that overlap, key rotation means every kiosk in the field stops accepting
updates on the same day.
"""

import base64
from typing import Iterable, List, Optional, Sequence, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey)

from desktop.threat_intel.bundle import BundleError, Manifest, canonical

#: Vendor public keys this build accepts, base64url (unpadded), Ed25519 raw.
#:
#: EMPTY BY DESIGN until a real vendor keypair exists. Nothing is placed here as
#: an example: an unverified-but-real-looking key in a trust anchor list is
#: indistinguishable from a real one once it is sitting there, which is the same
#: trap `trusted_publishers.TRUSTED_PUBLISHERS` documents for certificate
#: fingerprints.
#:
#: While it is empty, signature verification *fails closed*: no bundle can be
#: accepted through the update channel. That is correct -- an update channel
#: with no trust anchor is not an update channel, it is a download.
#:
#: To populate: run `python tools/vendor_key.py --generate`, keep the private
#: key offline, and paste the printed public key here.
TRUSTED_VENDOR_KEYS: Tuple[str, ...] = (
    # Vendor key 1, generated 2026-12-19. Fingerprint printed by
    # `tools/vendor_key.py --show`. The private half is NOT in this repository.
    "rYPhIByr04tIzNusfnbpwbqMphaXO7Gy-I4i36-TnVQ",
    # Weekly-update key, generated 2026-12-23, fingerprint SxYi93_3GDe1. Its
    # private half exists only as the SCANON_SIGNING_KEY secret of
    # github.com/avanzo-cyber/scanon-updates (it was never saved to disk).
    # If that repository or organisation is ever compromised, remove this
    # line in a release; key 1 above stays the offline master.
    "SxYi93_3GDe1F5jyiMfJ-SsVYczHCBRSIwbgkO4wYmY",
)


def b64encode(raw: bytes) -> str:
    """Unpadded base64url, matching the erasure certificate's encoding."""
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64decode(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


def load_private_key(path: str) -> Ed25519PrivateKey:
    """Load a vendor signing key. Vendor side only; never called on a kiosk."""
    try:
        with open(path, "rb") as fh:
            key = serialization.load_pem_private_key(fh.read(), password=None)
    except (OSError, ValueError, TypeError) as exc:
        raise BundleError(f"cannot load signing key {path}: {exc}")
    if not isinstance(key, Ed25519PrivateKey):
        raise BundleError(f"{path} is not an Ed25519 private key")
    return key


def generate_private_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def private_key_pem(key: Ed25519PrivateKey) -> bytes:
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption())


def public_key_b64(key) -> str:
    """Base64url of the raw public key, for TRUSTED_VENDOR_KEYS."""
    public = key.public_key() if isinstance(key, Ed25519PrivateKey) else key
    return b64encode(public.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw))


def sign_manifest(manifest: Manifest, key: Ed25519PrivateKey) -> bytes:
    """Sign a manifest. Returns the raw 64-byte signature."""
    return key.sign(canonical(manifest))


def verify_manifest(manifest: Manifest, signature: bytes,
                    trusted_keys: Optional[Sequence[str]] = None) -> str:
    """Verify a manifest's signature. Returns the key that verified it.

    Raises BundleError if no trusted key verifies it -- including when the
    trusted list is empty, which is the un-provisioned state. Failing closed
    there is deliberate: a kiosk with no trust anchor must refuse updates
    rather than accept whatever it is handed.

    The signature covers the manifest, and the manifest covers each payload
    file's digest, so verifying here plus `bundle.verify_payload_files`
    authenticates the corpus without signing a 200 MB file directly.
    """
    keys = list(TRUSTED_VENDOR_KEYS if trusted_keys is None else trusted_keys)
    if not keys:
        raise BundleError(
            "this build trusts no vendor signing key, so no bundle can be "
            "verified. See desktop/threat_intel/signing.TRUSTED_VENDOR_KEYS.")
    if not signature:
        raise BundleError("the bundle carries no signature")

    payload = canonical(manifest)
    for encoded in keys:
        try:
            public = Ed25519PublicKey.from_public_bytes(b64decode(encoded))
            public.verify(signature, payload)
            return encoded
        except (InvalidSignature, ValueError, TypeError):
            continue
    raise BundleError(
        "the bundle's signature does not verify against any key this build "
        "trusts -- it was not signed by the vendor, or it was modified after "
        "signing")


def fingerprint(encoded_key: str) -> str:
    """Short form of a public key, for logs and the operator's status line."""
    return (encoded_key or "")[:12]
