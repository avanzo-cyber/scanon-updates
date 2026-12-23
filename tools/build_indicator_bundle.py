"""
Build SCANON's offline indicator bundle.

Why an offline bundle at all
----------------------------
Every threat-intelligence API this project was wired to is unlicensed for
commercial use: AlienVault OTX's EULA forbids commercial exploitation outright,
abuse.ch's free tier says commercial users "may require a paid subscription",
and OPSWAT's free tier is 40 requests a day. A kiosk sold to a phone shop cannot
depend on any of them.

It also cannot depend on a network. The product's claim is that a customer's
data does not leave the shop, and a per-file hash lookup to a remote service is
exactly the thing that claim forbids -- a hash of a personal photo identifies
that photo.

So detection ships as data, licensed once, matched locally.

Sources
-------
Echap stalkerware-indicators (CC-BY 4.0 -- commercial use and redistribution
permitted with attribution), covering Android stalkerware specifically, which is
the threat a phone shop is actually asked about.

    https://github.com/AssoEchap/stalkerware-indicators

Attribution is a licence condition, not a courtesy: it is written into the
bundle and must be surfaced in the About screen and the report footer.

What goes in, and what each indicator is worth
----------------------------------------------
    APK SHA-256      exact match on the installed app. The agent already
                     captures this, so it works with no change to the agent.
    cert SHA-1       the durable one. A signing key survives a package rename,
                     and Android requires the same key for updates, so this
                     catches a repackaged app. Needs the agent to emit SHA-1
                     alongside the SHA-256 it captures today.
    package name     cheap and effective, but trivially changed by an author.
    cert org / CN    kept for completeness. Measured, not assumed: the corpus
                     carries only a handful of these, so this is a
                     nice-to-have rather than the strategy an earlier draft of
                     the plan claimed it was.

Usage
-----
    python tools/build_indicator_bundle.py --fetch
    python tools/build_indicator_bundle.py --source-dir <dir> --out assets/indicators.json
"""

import argparse
import csv
import hashlib
import json
import os
import sys
import urllib.request
from datetime import datetime, timezone
from typing import Optional

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from desktop.threat_intel import bundle as bundle_mod  # noqa: E402
from desktop.threat_intel import bundle_integrity  # noqa: E402
# AOSP test keys are public: they identify no one, so they never enter the corpus.
from desktop.threat_intel.public_keys import is_public_cert  # noqa: E402

ECHAP_BASE = "https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/"
ECHAP_FILES = ("ioc.yaml", "samples.csv", "rules.yar")

ATTRIBUTION = {
    "source": "Echap stalkerware-indicators",
    "url": "https://github.com/AssoEchap/stalkerware-indicators",
    "license": "CC-BY-4.0",
    "license_url": "https://creativecommons.org/licenses/by/4.0/",
    "notice": (
        "Stalkerware indicators by Echap "
        "(https://github.com/AssoEchap/stalkerware-indicators), licensed CC BY "
        "4.0 (https://creativecommons.org/licenses/by/4.0/). Adapted: converted "
        "to SCANON's format and filtered."
    ),
}

BUNDLE_FORMAT = 1

#: Oldest kiosk build that can read what this tool emits. Bump it only
#: alongside a change that an older build would MISREAD -- not merely fail
#: to read -- because raising it strands every kiosk below it.
MIN_KIOSK_VERSION = "3.0.0"


def fetch(dest: str) -> None:
    os.makedirs(dest, exist_ok=True)
    for name in ECHAP_FILES:
        path = os.path.join(dest, name)
        urllib.request.urlretrieve(ECHAP_BASE + name, path)
        print(f"  fetched {name:<14}{os.path.getsize(path):>10,} bytes")


def _load_yaml(path: str):
    try:
        import yaml
    except ImportError:
        raise SystemExit(
            "PyYAML is required to parse ioc.yaml.\n"
            "    python -m pip install PyYAML"
        )
    with open(path, encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def feed_dirs(source_dir: str) -> dict:
    """The extra feeds fetched into source_dir/feeds (indicator_feeds), by name."""
    import indicator_feeds
    base = os.path.join(source_dir, "feeds")
    out = {}
    for name in indicator_feeds.FEEDS:
        folder = os.path.join(base, name)
        if os.path.isdir(folder):
            inner = [os.path.join(folder, d) for d in os.listdir(folder)
                     if os.path.isdir(os.path.join(folder, d))]
            out[name] = inner[0] if len(inner) == 1 else folder
    return out


def build(source_dir: str, out_path: str, feeds: Optional[dict] = None) -> dict:
    ioc_path = os.path.join(source_dir, "ioc.yaml")
    samples_path = os.path.join(source_dir, "samples.csv")
    rules_path = os.path.join(source_dir, "rules.yar")

    for p in (ioc_path, samples_path):
        if not os.path.exists(p):
            raise SystemExit(f"Missing {p}. Run with --fetch first.")

    entries = _load_yaml(ioc_path) or []

    # app_id -> record. Keyed by the vendor/app name so every indicator that
    # points at the same product resolves to one finding rather than several.
    apps = {}
    # indicator -> app_id, for O(1) lookup at scan time.
    by_package, by_cert, by_apk_hash = {}, {}, {}
    cert_orgs, cname_res = {}, {}

    def app_slot(name: str) -> str:
        app_id = "".join(ch for ch in name.lower() if ch.isalnum()) or "unknown"
        apps.setdefault(app_id, {
            "id": app_id,
            "name": name,
            "aliases": [],
            "type": "stalkerware",
            "websites": [],
            "source": ATTRIBUTION["source"],
        })
        return app_id

    for entry in entries:
        name = entry.get("name") or "Unknown"
        app_id = app_slot(name)
        rec = apps[app_id]
        rec["type"] = entry.get("type", "stalkerware")
        for alias in (entry.get("names") or []):
            if alias != name and alias not in rec["aliases"]:
                rec["aliases"].append(alias)
        for site in (entry.get("websites") or []):
            if site not in rec["websites"]:
                rec["websites"].append(site)

        for pkg in (entry.get("packages") or []):
            by_package[str(pkg).strip().lower()] = app_id
        for cert in (entry.get("certificates") or []):
            cert = str(cert).strip().upper()
            if len(cert) == 40 and not is_public_cert(cert):
                by_cert[cert] = app_id
        for org in (entry.get("certificate_organizations") or []):
            cert_orgs[str(org).strip().lower()] = app_id
        for pattern in (entry.get("certificate_cname_re") or []):
            cname_res[str(pattern)] = app_id

    # samples.csv carries the APK hashes, and additional packages and certs
    # that ioc.yaml does not list.
    with open(samples_path, encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            app_name = (row.get("App") or "").strip()
            app_id = app_slot(app_name) if app_name else None

            sha256 = (row.get("SHA256") or "").strip().lower()
            pkg = (row.get("Package Name") or "").strip().lower()
            cert = (row.get("Certificate") or "").strip().upper()

            # Fall back to the app this package or cert is already known to be,
            # so a row with no App column still lands somewhere sensible.
            resolved = app_id or by_package.get(pkg) or by_cert.get(cert)
            if not resolved:
                continue

            if len(sha256) == 64:
                by_apk_hash[sha256] = resolved
            if pkg and "." in pkg:
                by_package.setdefault(pkg, resolved)
            if len(cert) == 40 and not is_public_cert(cert):
                by_cert.setdefault(cert, resolved)

    raw = {"apps": apps, "by_apk_sha256": by_apk_hash, "by_package": by_package,
           "attribution": [ATTRIBUTION]}
    if feeds:
        import indicator_feeds
        for name, stats in indicator_feeds.merge(raw, feeds).items():
            print(f"  {name:<10}{stats['campaigns']:>5} campaigns  {stats['sha256']:>7,} "
                  f"hashes  {stats['packages']:>4} package names")

    yara_rules = ""
    if os.path.exists(rules_path):
        with open(rules_path, encoding="utf-8") as fh:
            yara_rules = fh.read()

    bundle = {
        "bundle_format": BUNDLE_FORMAT,
        "built_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "attribution": raw["attribution"],
        "counts": {
            "apps": len(apps),
            "apk_sha256": len(by_apk_hash),
            "certificates_sha1": len(by_cert),
            "packages": len(by_package),
            "certificate_organizations": len(cert_orgs),
            "certificate_cname_patterns": len(cname_res),
        },
        "apps": apps,
        "by_apk_sha256": by_apk_hash,
        "by_certificate_sha1": by_cert,
        "by_package": by_package,
        "by_certificate_org": cert_orgs,
        "certificate_cname_patterns": cname_res,
        "yara_rules": yara_rules,
    }

    # A content digest over the indicators only -- not `built_at` -- so
    # rebuilding an unchanged corpus produces the same version and the kiosk can
    # tell "no new data" from "new data".
    #
    # Computed by the same module the kiosk verifies with
    # (desktop.threat_intel.bundle_integrity), not by a second copy of the
    # calculation here. Two copies drift, and a drifted digest either rejects
    # every bundle in the field or makes verification a formality that always
    # passes.
    bundle["content_sha256"] = bundle_integrity.content_digest(bundle)
    bundle["version"] = bundle["content_sha256"][:12]

    ok, reason = bundle_integrity.verify(bundle)
    if not ok:
        # The builder refuses to emit a bundle the kiosk would reject.
        raise SystemExit(f"Refusing to write an unverifiable bundle: {reason}")

    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(bundle, fh, indent=1, sort_keys=True)

    return bundle


def write_v2(raw: dict, out_dir: str, sequence: int,
             version: str = "") -> bundle_mod.Manifest:
    """Write a format 2 bundle directory from a format 1 corpus dict.

    Takes the parsed corpus rather than a source directory so the same writer
    serves both a fresh build from upstream and a conversion of the format 1
    bundle already shipping -- the two must not be able to disagree about what
    the corpus contains.

    `sequence` is the monotonic counter a kiosk uses for anti-rollback. It is
    an argument rather than derived from the content, because "is this newer
    than what I have" is a release decision, not a property of the data: a
    rebuild of an unchanged corpus must not be able to present itself as an
    update.
    """
    os.makedirs(out_dir, exist_ok=True)

    # Per-indicator source attribution. Format 1 recorded attribution only for
    # the bundle as a whole, which stops working the moment the corpus draws on
    # more than one feed (Workstream A5) -- a finding has to be able to name
    # which source identified it.
    source_name = ATTRIBUTION["source"]
    apps = {app_id: {**record, "source": record.get("source") or source_name}
            for app_id, record in (raw.get("apps") or {}).items()}

    counts = bundle_mod.write_sqlite(
        os.path.join(out_dir, bundle_mod.INDICATORS_NAME),
        apps=apps,
        apk_hashes=raw.get("by_apk_sha256") or {},
        cert_sha1=raw.get("by_certificate_sha1") or {},
        packages=raw.get("by_package") or {},
        cert_orgs=raw.get("by_certificate_org") or {},
        cname_patterns=raw.get("certificate_cname_patterns") or {},
        meta={"built_at": raw["built_at"],
              "source": ", ".join(a["source"] for a in raw.get("attribution") or [])
              or source_name},
    )

    rules_path = os.path.join(out_dir, bundle_mod.RULES_NAME)
    with open(rules_path, "w", encoding="utf-8") as fh:
        fh.write(raw.get("yara_rules") or "")

    files = {name: bundle_mod.file_digest(os.path.join(out_dir, name))
             for name in (bundle_mod.INDICATORS_NAME, bundle_mod.RULES_NAME)}

    manifest = bundle_mod.Manifest(
        bundle_format=bundle_mod.BUNDLE_FORMAT,
        # Defaults to the corpus content digest, so an unchanged corpus is
        # recognisable, while `sequence` is what decides precedence.
        version=version or raw["content_sha256"][:12],
        sequence=int(sequence),
        built_at=raw["built_at"],
        min_kiosk_version=MIN_KIOSK_VERSION,
        counts=counts,
        sources=list(raw.get("attribution") or [ATTRIBUTION]),
        files=files,
    )
    with open(os.path.join(out_dir, bundle_mod.MANIFEST_NAME), "w",
              encoding="utf-8") as fh:
        json.dump(manifest.to_dict(), fh, indent=1, sort_keys=True)

    # The builder refuses to emit a bundle the kiosk would reject.
    bundle_mod.verify_payload_files(manifest, out_dir)
    return manifest


def build_v2(source_dir: str, out_dir: str, sequence: int,
             version: str = "", feeds: Optional[dict] = None) -> bundle_mod.Manifest:
    """Build a format 2 bundle from the upstream corpus.

    Reuses `build()`'s parsing rather than re-implementing it. The format 1
    JSON is written to a scratch path and immediately removed; the parse is the
    expensive part and it is what gets shared.
    """
    os.makedirs(out_dir, exist_ok=True)
    scratch = os.path.join(out_dir, "_v1_scratch.json")
    try:
        raw = build(source_dir, scratch, feeds)
    finally:
        if os.path.exists(scratch):
            os.remove(scratch)
    return write_v2(raw, out_dir, sequence, version)


def convert_v1(json_path: str, out_dir: str, sequence: int,
               version: str = "") -> bundle_mod.Manifest:
    """Convert an existing format 1 bundle to format 2, without re-fetching.

    Two reasons this exists rather than always rebuilding from upstream:

      * **Migration.** Every kiosk in the field carries a format 1 bundle. The
        first format 2 release should contain exactly the corpus those kiosks
        already have, so the change of format is not also a change of data --
        one variable at a time when something goes wrong in the field.
      * **Reproducibility.** Upstream moves. Re-emitting a past release has to
        be possible from the artefact that was shipped, not from whatever the
        source repository says today.
    """
    with open(json_path, "r", encoding="utf-8") as fh:
        raw = json.load(fh)

    ok, reason = bundle_integrity.verify(raw)
    if not ok:
        raise SystemExit(f"Refusing to convert an unverifiable bundle: {reason}")
    return write_v2(raw, out_dir, sequence, version)


def main() -> None:
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--fetch", action="store_true",
                   help="Download the upstream corpus before building")
    p.add_argument("--source-dir", default=os.path.join(root, "build_cache", "indicators"),
                   help="Where the upstream files live")
    p.add_argument("--out", default=os.path.join(root, "assets", "indicators.json"),
                   help="Format 1 bundle output path")
    p.add_argument("--v2", action="store_true",
                   help="Build a format 2 bundle directory (SQLite corpus)")
    p.add_argument("--out-dir", default=os.path.join(root, "build_cache", "bundle"),
                   help="Format 2 output directory (--v2)")
    p.add_argument("--sequence", type=int, default=0,
                   help="Monotonic sequence for this release (--v2). A kiosk "
                        "refuses any bundle whose sequence is not greater than "
                        "what it already has.")
    p.add_argument("--version", default="",
                   help="Human-readable version (--v2). Defaults to the "
                        "corpus content digest.")
    p.add_argument("--from-json", default="",
                   help="Convert an existing format 1 bundle instead of "
                        "rebuilding from upstream (--v2). Use this for the "
                        "first format 2 release, so the format change is not "
                        "also a data change.")
    p.add_argument("--echap-only", action="store_true",
                   help="Leave out the other feeds (indicator_feeds)")
    args = p.parse_args()

    if args.fetch:
        import indicator_feeds
        print(f"Fetching Echap corpus into {args.source_dir}")
        fetch(args.source_dir)
        if not args.echap_only:
            print("Fetching the other licensed feeds")
            indicator_feeds.fetch(os.path.join(args.source_dir, "feeds"))
        print()
    feeds = {} if args.echap_only else feed_dirs(args.source_dir)

    if args.v2:
        if args.sequence <= 0:
            raise SystemExit(
                "--sequence must be a positive integer, greater than the "
                "sequence of the last bundle you published. It is what stops a "
                "kiosk accepting an older bundle replayed at it.")
        if args.from_json:
            manifest = convert_v1(args.from_json, args.out_dir, args.sequence,
                                  args.version)
        else:
            manifest = build_v2(args.source_dir, args.out_dir, args.sequence,
                                args.version, feeds)
        print(f"Built {args.out_dir}")
        print(f"  format       {manifest.bundle_format}")
        print(f"  sequence     {manifest.sequence}")
        print(f"  version      {manifest.version}")
        print(f"  built_at     {manifest.built_at}")
        for key, value in sorted(manifest.counts.items()):
            print(f"  {key:<28}{value:>9,}")
        for name, digest in sorted(manifest.files.items()):
            size = os.path.getsize(os.path.join(args.out_dir, name))
            print(f"  {name:<28}{size:>9,} bytes  {digest[:12]}")
        print(f"\n  {ATTRIBUTION['notice']}")
        print("\nUnsigned. No kiosk will accept it until it is signed:")
        print(f"    python tools/sign_bundle.py {args.out_dir} --key <key.pem>")
        return

    bundle = build(args.source_dir, args.out, feeds)

    print(f"Built {args.out}")
    print(f"  version      {bundle['version']}")
    print(f"  size         {os.path.getsize(args.out):,} bytes")
    for key, value in bundle["counts"].items():
        print(f"  {key:<28}{value:>7,}")
    print(f"\n  {ATTRIBUTION['notice']}")


if __name__ == "__main__":
    main()
