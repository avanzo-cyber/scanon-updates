"""
Build, sign and stage this week's threat-data update. Run by the weekly job
(.github/workflows in the updates repository); runnable by hand the same way.

    python tools/publish_update.py --key <signing-key.pem> --out <folder>
        [--previous <url or path of the current latest.json>]

Writes into <folder>:
    scanon-indicators-<sequence>.scanonbundle   the signed bundle
    latest.json                                  the index tablets read

and nothing else, so the folder is exactly what is published.

The sequence is the build's UTC hour (2026122806): it only grows, and a
second build in the same hour is refused, as a kiosk refuses any bundle not
newer than what it has. When the data is unchanged since `--previous`, no new
bundle is made: the old one is kept and only the index's `checked_at` moves,
so tablets do not download the same data again.

Refuses to publish when the corpus shrinks by more than a third against
`--previous`: an upstream outage or a format change should fail the job
loudly, not ship a gutted database. (A kiosk also keeps its shipped data;
an update only ever adds.)
"""

import argparse
import json
import os
import shutil
import sys
import tempfile
import urllib.request
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from desktop.threat_intel import bundle as bundle_mod  # noqa: E402
from desktop.updates import channel  # noqa: E402

#: The largest drop in indicator count a weekly build may show.
MAX_SHRINK = 1 / 3


def read_previous(where: str):
    if not where:
        return None
    try:
        if where.lower().startswith("https://"):
            return channel.fetch_index(where)
        with open(where, encoding="utf-8") as fh:
            return channel.parse_index(fh.read())
    except (OSError, channel.IndexError_) as exc:
        print(f"  no usable previous index ({exc}); publishing fresh")
        return None


def total(counts: dict) -> int:
    return sum(int(counts.get(k, 0)) for k in ("apk_sha256", "certificates_sha1", "packages"))


def publish(key_path: str, out_dir: str, previous=None, source_dir: str = "",
            fetch: bool = True, now: datetime = None) -> dict:
    """Returns the index written. Raises SystemExit on any refusal."""
    import build_indicator_bundle as builder
    import indicator_feeds
    import sign_bundle

    now = now or datetime.now(timezone.utc)
    sequence = int(now.strftime("%Y%m%d%H"))
    if previous and sequence <= int(previous["sequence"]):
        raise SystemExit(f"Sequence {sequence} is not above the published "
                         f"{previous['sequence']}; wait an hour and run again.")

    work = tempfile.mkdtemp(prefix="scanon_publish_")
    try:
        source_dir = source_dir or os.path.join(work, "sources")
        if fetch:
            builder.fetch(source_dir)
            indicator_feeds.fetch(os.path.join(source_dir, "feeds"))
        feeds = builder.feed_dirs(source_dir)
        bundle_dir = os.path.join(work, "bundle")
        manifest = builder.build_v2(source_dir, bundle_dir, sequence, feeds=feeds)

        os.makedirs(out_dir, exist_ok=True)
        checked = now.strftime("%Y-%m-%dT%H:%M:%SZ")
        if previous and previous.get("version") == manifest.version:
            index = dict(previous)
            index["checked_at"] = checked
            print(f"  unchanged since {previous['sequence']} ({manifest.version}); "
                  "index refreshed only")
        else:
            if previous and total(previous.get("counts") or {}):
                before, after = total(previous["counts"]), total(manifest.counts)
                if after < before * (1 - MAX_SHRINK):
                    raise SystemExit(f"Refusing to publish: the corpus shrank from "
                                     f"{before:,} to {after:,} indicators. Check the "
                                     "upstream feeds.")
            sign_bundle.sign_directory(bundle_dir, key_path)
            name = f"scanon-indicators-{sequence}{bundle_mod.ARCHIVE_SUFFIX}"
            archive = sign_bundle.pack(bundle_dir, os.path.join(out_dir, name))
            index = channel.make_index(sequence, manifest.version, manifest.built_at, name,
                                       bundle_mod.file_digest(archive),
                                       os.path.getsize(archive), manifest.counts)
            index["checked_at"] = checked
            index["sources"] = [s.get("source", "") for s in manifest.sources]
            print(f"  new bundle {name}: {os.path.getsize(archive):,} bytes")
        # Keep only the bundle the index names.
        for stale in os.listdir(out_dir):
            if stale.endswith(bundle_mod.ARCHIVE_SUFFIX) and stale != index["archive"]:
                os.remove(os.path.join(out_dir, stale))
        with open(os.path.join(out_dir, "latest.json"), "w", encoding="utf-8") as fh:
            json.dump(index, fh, indent=1, sort_keys=True)
        return index
    finally:
        shutil.rmtree(work, ignore_errors=True)


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--key", required=True, help="signing key (PEM)")
    p.add_argument("--out", required=True, help="folder to publish")
    p.add_argument("--previous", default="", help="current latest.json (URL or path)")
    args = p.parse_args()
    index = publish(args.key, args.out, read_previous(args.previous))
    print(json.dumps({k: index[k] for k in ("sequence", "version", "archive", "counts")},
                     indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
