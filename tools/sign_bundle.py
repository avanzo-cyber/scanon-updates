"""
Sign a bundle directory and pack it into a distributable archive.

Runs on the vendor side, on the machine that holds the signing key -- never on a
kiosk. The output is a single `.scanonbundle` file a retailer can download or
carry on a USB stick, and which no kiosk will accept unless this signature
verifies against a key compiled into its build.

What gets signed, and what that covers
--------------------------------------
The signature is over the canonical manifest. The manifest carries the SHA-256
of `indicators.sqlite` and `rules.yar`. So one 64-byte signature authenticates a
corpus of any size, and editing either payload file breaks the digest check even
though the signature still verifies. Both are checked on the kiosk, in that
order.

Usage
-----
    python tools/build_indicator_bundle.py --fetch
    python tools/build_indicator_bundle.py --v2 --sequence 1 --out-dir build_cache/bundle
    python tools/sign_bundle.py build_cache/bundle --key vendor_signing_key.pem
    # -> build_cache/bundle/../scanon-indicators-1.scanonbundle

Then verify it exactly as a kiosk would, before shipping it:

    python tools/verify_bundle.py scanon-indicators-1.scanonbundle
"""

import argparse
import json
import os
import sys
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from desktop.threat_intel import bundle as bundle_mod  # noqa: E402
from desktop.threat_intel import signing  # noqa: E402


def sign_directory(directory: str, key_path: str) -> bundle_mod.Manifest:
    """Sign the manifest in `directory`, writing `manifest.sig` beside it."""
    manifest_path = os.path.join(directory, bundle_mod.MANIFEST_NAME)
    if not os.path.exists(manifest_path):
        raise SystemExit(f"No {bundle_mod.MANIFEST_NAME} in {directory}. "
                         f"Build the bundle first.")

    with open(manifest_path, "r", encoding="utf-8") as fh:
        manifest = bundle_mod.Manifest.from_dict(json.load(fh))

    # Refuse to sign a bundle whose payload does not match its own manifest.
    # Signing it would produce a genuinely-signed artefact that every kiosk
    # then rejects at the digest check -- which looks, from the field, exactly
    # like an attack.
    bundle_mod.verify_payload_files(manifest, directory)

    key = signing.load_private_key(key_path)
    signature = signing.sign_manifest(manifest, key)
    with open(os.path.join(directory, bundle_mod.SIGNATURE_NAME), "wb") as fh:
        fh.write(signature)

    public = signing.public_key_b64(key)
    if public not in signing.TRUSTED_VENDOR_KEYS:
        print(f"  WARNING: this key's public half is not in "
              f"TRUSTED_VENDOR_KEYS, so this build would refuse the bundle "
              f"you just signed. Key: {public}")
    return manifest


def pack(directory: str, out_path: str) -> str:
    """Zip the four bundle members into a distributable archive."""
    parent = os.path.dirname(os.path.abspath(out_path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    # ZIP_DEFLATED: the SQLite corpus compresses well, and the archive travels
    # over a shop's connection or on a USB stick.
    with zipfile.ZipFile(out_path, "w", zipfile.ZIP_DEFLATED) as archive:
        for name in bundle_mod.ARCHIVE_MEMBERS:
            source = os.path.join(directory, name)
            if not os.path.exists(source):
                if name == bundle_mod.RULES_NAME:
                    continue        # a corpus with no rules is valid
                raise SystemExit(f"Missing {name} in {directory}")
            archive.write(source, arcname=name)
    return out_path


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("directory", help="the bundle directory to sign")
    parser.add_argument("--key", required=True,
                        help="the vendor signing key (PEM)")
    parser.add_argument("--out", default="",
                        help="archive path (default: alongside the directory)")
    args = parser.parse_args()

    manifest = sign_directory(args.directory, args.key)

    out = args.out or os.path.join(
        os.path.dirname(os.path.abspath(args.directory)),
        f"scanon-indicators-{manifest.sequence}{bundle_mod.ARCHIVE_SUFFIX}")
    pack(args.directory, out)

    print(f"Signed and packed {out}")
    print(f"  sequence     {manifest.sequence}")
    print(f"  version      {manifest.version}")
    print(f"  built_at     {manifest.built_at}")
    print(f"  size         {os.path.getsize(out):,} bytes")
    for key, value in sorted(manifest.counts.items()):
        print(f"  {key:<28}{value:>9,}")
    print()
    print("Verify it as a kiosk would before shipping:")
    print(f"    python tools/verify_bundle.py {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
