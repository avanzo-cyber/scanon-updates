"""
Threat-data feeds beyond Echap, each under a licence that allows a sold product.

Checked 2026-12-23. A source goes in only when its own repository grants
commercial use; publishing without a licence is not permission.

    ESET malware-ioc            BSD-2-Clause  https://github.com/eset/malware-ioc
        Hashes from ESET Research's published investigations: Android
        campaigns (SpyLoan, VajraSpy, NGate, GravityRAT...) and files for other
        platforms, which the file check of a phone's storage can use.
    MVT indicators              MIT           https://github.com/mvt-project/mvt-indicators
        The collections kept in that repository (Predator, RCS Lab, WyrmSpy,
        BTMOB, ResidentBat...). Its index also points to other organisations'
        files; those are not read, as they carry their own licences.
    Amnesty Tech investigations CC-BY-2.0     https://github.com/AmnestyTech/investigations
        Indicators from Amnesty International's Security Lab investigations
        (NoviSpy, DoNot, FinFisher...).

Not used, and why: Citizen Lab (CC BY-NC-SA: non-commercial), abuse.ch /
MalwareBazaar (commercial use needs a paid subscription), Zimperium, Doctor
Web, Cleafy, ThreatFabric (no licence published), YARA Forge (GPL-3.0).

What is taken: SHA-256 file hashes (an exact match on an installed app or a
file) and, from MVT and Amnesty, the package names of the spyware they
document. A package name alone never flags an app that came with the phone
(pipeline, behaviour of name-only matches).
"""

import io
import os
import re
import tarfile
import urllib.request
from typing import Dict, List, Optional, Tuple

#: Name, tarball URL, folder, licence, attribution notice.
FEEDS = {
    "eset": {
        "source": "ESET malware-ioc",
        "url": "https://github.com/eset/malware-ioc",
        "tarball": "https://codeload.github.com/eset/malware-ioc/tar.gz/refs/heads/master",
        "license": "BSD-2-Clause",
        "license_url": "https://github.com/eset/malware-ioc/blob/master/LICENSE",
        "notice": ("Indicators of compromise by ESET Research "
                   "(https://github.com/eset/malware-ioc), Copyright (c) ESET spol. s r.o., "
                   "licensed under the BSD 2-Clause License. Adapted: hashes extracted "
                   "and converted to SCANON's format."),
    },
    "mvt": {
        "source": "MVT indicators",
        "url": "https://github.com/mvt-project/mvt-indicators",
        "tarball": "https://codeload.github.com/mvt-project/mvt-indicators/tar.gz/refs/heads/main",
        "license": "MIT",
        "license_url": "https://github.com/mvt-project/mvt-indicators/blob/main/LICENSE",
        "notice": ("Indicators from the Mobile Verification Toolkit project "
                   "(https://github.com/mvt-project/mvt-indicators), licensed under the "
                   "MIT License. Adapted: hashes and package names extracted."),
    },
    "amnesty": {
        "source": "Amnesty Tech investigations",
        "url": "https://github.com/AmnestyTech/investigations",
        "tarball": "https://codeload.github.com/AmnestyTech/investigations/tar.gz/refs/heads/master",
        "license": "CC-BY-2.0",
        "license_url": "https://creativecommons.org/licenses/by/2.0/",
        "notice": ("Indicators by Amnesty International's Security Lab "
                   "(https://github.com/AmnestyTech/investigations), licensed CC BY 2.0 "
                   "(https://creativecommons.org/licenses/by/2.0/). Adapted: hashes and "
                   "package names extracted."),
    },
}

#: The licence text a BSD or MIT notice must travel with, read from the
#: fetched repository.
LICENSE_FILES = ("LICENSE", "LICENSE.txt", "LICENSE.md", "COPYING")

_SHA256 = re.compile(r"^[0-9a-fA-F]{64}$")
_SHA256_ANY = re.compile(r"\b([0-9a-fA-F]{64})\b")
_PACKAGE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z0-9_]+)+$")
#: Upper bounds per feed, so a broken or hostile upstream cannot balloon
#: every kiosk's corpus.
MAX_HASHES_PER_FEED = 200_000
MAX_PACKAGES_PER_FEED = 5_000

#: File names under a feed's folder that hold SHA-256 hashes, one per line.
_HASH_FILES = ("samples.sha256", "sha256.txt", "sha256.csv", "hashes_sha256.txt")
_PACKAGE_FILES = ("package_names.txt",)


def fetch(dest: str, names=tuple(FEEDS)) -> Dict[str, str]:
    """Download and unpack each feed into dest/<name>. Returns name -> folder.

    Extraction refuses links, devices and paths that leave the folder
    (tarfile's "data" filter), as the archive comes from the internet.
    """
    out = {}
    for name in names:
        feed = FEEDS[name]
        target = os.path.join(dest, name)
        os.makedirs(target, exist_ok=True)
        request = urllib.request.Request(feed["tarball"],
                                         headers={"User-Agent": "scanon-indicator-builder"})
        with urllib.request.urlopen(request, timeout=120) as response:
            data = response.read(200 * 1024 * 1024 + 1)
        if len(data) > 200 * 1024 * 1024:
            raise SystemExit(f"{name}: archive larger than 200 MB, refusing")
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
            archive.extractall(target, filter="data")
        # codeload wraps everything in "<repo>-<branch>/".
        inner = [os.path.join(target, d) for d in os.listdir(target)
                 if os.path.isdir(os.path.join(target, d))]
        out[name] = inner[0] if len(inner) == 1 else target
        print(f"  fetched {name:<10}{len(data):>12,} bytes")
    return out


def license_text(root: str) -> str:
    for name in LICENSE_FILES:
        path = os.path.join(root, name)
        if os.path.isfile(path):
            with open(path, encoding="utf-8", errors="replace") as fh:
                return fh.read(20_000).strip()
    return ""


def _read(path: str, limit: int = 20 * 1024 * 1024) -> str:
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.read(limit)


def _hashes_in(path: str) -> List[str]:
    out = []
    for line in _read(path).splitlines():
        line = line.strip().split(",")[0].split()[0] if line.strip() else ""
        if _SHA256.match(line):
            out.append(line.lower())
    return out


def _packages_in(path: str) -> List[str]:
    return [line.strip() for line in _read(path).splitlines()
            if _PACKAGE.match(line.strip()) and len(line.strip()) <= 200
            and not reserved_name(line.strip())]


def reserved_name(package: str) -> bool:
    """A name in Android's, Google's or a phone maker's namespace. Spyware
    documented under such a name ("com.android.core") could share it with a
    real app on some phone, and a name alone would then flag that phone. A
    fake using one is still caught by SCANON's impersonation rules."""
    from desktop.scanner import oem_catalogue
    package = package.lower()
    return (oem_catalogue.is_platform_name(package) or package.startswith("com.google.")
            or oem_catalogue.family_for_package(package) is not None)


def _title(folder: str, fallback: str) -> str:
    """A readable campaign name from the folder's README, else its name."""
    for name in ("README.adoc", "README.md", "readme.md"):
        path = os.path.join(folder, name)
        if os.path.isfile(path):
            for line in _read(path, 4096).splitlines():
                line = line.strip()
                if line.startswith(("= ", "# ")):
                    title = line[2:].strip()
                    title = re.sub(r"\s*[-–—:]*\s*Indicators of Compromise(\s*\(IoCs?\))?\s*$",
                                   "", title, flags=re.I)
                    title = re.sub(r"\s+", " ", title).strip(" -–—:")
                    if title:
                        return title[:90]
    words = re.sub(r"^\d{4}[-_]\d{2}[-_]\d{2}[-_]?", "", os.path.basename(folder))
    return words.replace("_", " ").replace("-", " ").strip().title()[:90] or fallback


def _short_name(rel: str) -> str:
    """'spyloan' -> 'Spyloan'; 'quarterly_reports/2024_h1' -> 'ESET threat report
    2024 H1'."""
    parts = rel.replace("\\", "/").split("/")
    if parts[0] == "quarterly_reports" or parts[0].startswith("threat_report"):
        return ("ESET threat report " + " ".join(parts[1:]).replace("_", " ").upper()).strip()
    top = re.sub(r"^\d{4}[-_]\d{2}[-_]\d{2}[-_]?", "", parts[0])
    return top.replace("_", " ").replace("-", " ").title()[:90]


def _collection_name(folder: str) -> Optional[str]:
    path = os.path.join(folder, "collection.yaml")
    if not os.path.isfile(path):
        return None
    m = re.search(r'^name:\s*"?([^"\n]+)"?\s*$', _read(path, 4096), re.M)
    return m.group(1).strip()[:90] if m else None


def parse(name: str, root: str) -> Tuple[Dict[str, dict], Dict[str, str], Dict[str, str]]:
    """apps, sha256 -> app_id, package -> app_id for one fetched feed.

    One app record per campaign folder, named after it, so a match says which
    investigation identified the app.
    """
    feed = FEEDS[name]
    apps: Dict[str, dict] = {}
    hashes: Dict[str, str] = {}
    packages: Dict[str, str] = {}
    for folder, _dirs, files in sorted(os.walk(root)):
        rel = os.path.relpath(folder, root)
        if rel.startswith((".", "tools")) or "/." in rel.replace("\\", "/"):
            continue
        found_hashes: List[str] = []
        found_packages: List[str] = []
        for file in files:
            path = os.path.join(folder, file)
            if file in _HASH_FILES:
                found_hashes.extend(_hashes_in(path))
            elif file in _PACKAGE_FILES and name != "eset":
                found_packages.extend(_packages_in(path))
        if not found_hashes and not found_packages:
            continue
        headline = _title(folder, rel)
        if name in ("eset", "amnesty"):
            # Their folders are the campaign's short name (spyloan, ngate,
            # 2024-12-16_serbia_novispy); README titles are blog headlines or
            # generic ("Technical Report").
            campaign = _short_name(rel)
        else:
            campaign = _collection_name(folder) or headline
        app_id = (name + "_" + re.sub(r"[^a-z0-9]+", "_", rel.lower())).strip("_")[:120]
        apps[app_id] = {
            "id": app_id,
            "name": campaign,
            "aliases": [headline] if headline != campaign else [],
            "type": "spyware" if name in ("mvt", "amnesty") else "malware",
            "websites": [],
            "source": feed["source"],
        }
        for h in found_hashes:
            if len(hashes) < MAX_HASHES_PER_FEED:
                hashes.setdefault(h, app_id)
        for p in found_packages:
            if len(packages) < MAX_PACKAGES_PER_FEED:
                packages.setdefault(p.lower(), app_id)
    return apps, hashes, packages


def attribution(name: str, root: str) -> dict:
    feed = FEEDS[name]
    record = {k: feed[k] for k in ("source", "url", "license", "license_url", "notice")}
    text = license_text(root)
    if text and feed["license"] in ("BSD-2-Clause", "MIT"):
        # These licences require their text to travel with the data.
        record["license_text"] = text
    return record


def merge(raw: dict, fetched: Dict[str, str]) -> dict:
    """Add each fetched feed to a corpus built from Echap (build_indicator_bundle).

    Echap's entries win on any conflict: it is the curated stalkerware list
    the product was built on. Returns per-feed counts.
    """
    stats = {}
    for name, root in fetched.items():
        apps, hashes, packages = parse(name, root)
        added_h = added_p = 0
        for h, app_id in hashes.items():
            if h not in raw["by_apk_sha256"]:
                raw["by_apk_sha256"][h] = app_id
                added_h += 1
        for p, app_id in packages.items():
            if p not in raw["by_package"]:
                raw["by_package"][p] = app_id
                added_p += 1
        used = set(raw["by_apk_sha256"].values()) | set(raw["by_package"].values())
        for app_id, record in apps.items():
            if app_id in used:
                raw["apps"][app_id] = record
        raw["attribution"].append(attribution(name, root))
        stats[name] = {"campaigns": sum(1 for a in apps if a in used),
                       "sha256": added_h, "packages": added_p}
    return stats
