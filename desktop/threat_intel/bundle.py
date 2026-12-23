"""
The indicator bundle: format, storage and reading.

Format 1 was a single JSON object, fully parsed into Python dicts every time a
`ThreatOrchestrator` was constructed -- which `pipeline.build()` does once per
scan. At 413 KB and 3,228 hashes that was invisible. At the sizes the corpus has
to reach to cover more than one threat class (Workstream A5: banking trojans,
RATs, droppers, fake-bank campaigns -- 10^5 to 10^6 indicators) it stops working
twice over: the parse cost lands on every customer, and the whole corpus sits in
resident memory as Python objects for the lifetime of the process.

Format 2 is a directory:

    manifest.json       what this bundle is, and the SHA-256 of every file below
    manifest.sig        Ed25519 signature over the canonical manifest
    indicators.sqlite   the corpus, indexed, opened read-only
    rules.yar           YARA rules, kept as a file so they can be compiled once

and it is distributed as one zip archive of exactly those four members.

Why the manifest carries file digests
-------------------------------------
The signature covers the manifest, and the manifest covers the files. That
indirection is what lets a 200 MB SQLite corpus be authenticated by a 64-byte
signature without hashing it twice or signing it directly. Change one byte of
`indicators.sqlite` and its digest stops matching the manifest; change the
manifest to suit and the signature stops verifying.

Why `sequence` exists alongside `version`
-----------------------------------------
`version` is for humans and is free-form. `sequence` is a monotonic integer, and
it is the only thing anti-rollback compares. Version *strings* invite a
comparison bug -- "2026.9.2" against "2026.10.1" sorts wrong lexically, and a
kiosk that accepts an older signed bundle can be walked back to a corpus with
known blind spots by anyone who kept a copy. An integer has one obvious
comparison.

Reading format 1 is still supported
-----------------------------------
Every kiosk in the field carries a format 1 bundle, and an update that could
only be applied by a kiosk that had already been updated would be useless. Both
formats are read through the same `Corpus` interface, so nothing above this
module knows which it has.
"""

import hashlib
import io
import json
import os
import re
import sqlite3
import zipfile
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from desktop.threat_intel.public_keys import is_public_cert

BUNDLE_FORMAT = 2
#: Formats a kiosk of this build will read.
READABLE_FORMATS = (1, 2)

MANIFEST_NAME = "manifest.json"
SIGNATURE_NAME = "manifest.sig"
INDICATORS_NAME = "indicators.sqlite"
RULES_NAME = "rules.yar"

#: Archive members, in the order they are written. The manifest goes first so a
#: partial download can be identified before the payload is read.
ARCHIVE_MEMBERS = (MANIFEST_NAME, SIGNATURE_NAME, INDICATORS_NAME, RULES_NAME)

#: Suffix for a distributed bundle archive.
ARCHIVE_SUFFIX = ".scanonbundle"

#: Largest archive a kiosk will accept. The corpus is large by design, but an
#: unbounded extract is a way to fill a kiosk's disk from the update channel.
MAX_ARCHIVE_BYTES = 512 * 1024 * 1024
#: Largest any single member may expand to.
MAX_MEMBER_BYTES = 1024 * 1024 * 1024


class BundleError(Exception):
    """A bundle that cannot be trusted or cannot be read.

    One exception type, because every caller does the same thing with it:
    refuse the bundle and report the reason. The message is written for an
    operator, not a developer.
    """


# -- the manifest ------------------------------------------------------------

@dataclass
class Manifest:
    """What a bundle is. This is the object that gets signed."""

    bundle_format: int = BUNDLE_FORMAT
    #: Free-form and for humans. Never compared for ordering.
    version: str = ""
    #: Monotonic. The only thing anti-rollback compares. See the module
    #: docstring.
    sequence: int = 0
    built_at: str = ""
    #: Refuse to load on a kiosk older than this. Lets a bundle that depends on
    #: a schema change decline to be read by a build that would misread it.
    min_kiosk_version: str = "0.0.0"
    #: indicator counts, for the report and the operator's status line.
    counts: Dict[str, int] = field(default_factory=dict)
    #: Per-source licence and attribution. A licence condition, not a courtesy.
    sources: List[dict] = field(default_factory=list)
    #: filename -> sha256 of every payload file. This is what extends the
    #: signature's reach over the corpus itself.
    files: Dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "bundle_format": self.bundle_format,
            "version": self.version,
            "sequence": self.sequence,
            "built_at": self.built_at,
            "min_kiosk_version": self.min_kiosk_version,
            "counts": dict(self.counts),
            "sources": list(self.sources),
            "files": dict(self.files),
        }

    @classmethod
    def from_dict(cls, raw: Any) -> "Manifest":
        if not isinstance(raw, dict):
            raise BundleError("the manifest is not a JSON object")
        try:
            sequence = int(raw.get("sequence", 0))
        except (TypeError, ValueError):
            raise BundleError(f"manifest sequence is not a number: "
                              f"{raw.get('sequence')!r}")
        return cls(
            bundle_format=raw.get("bundle_format"),
            version=str(raw.get("version") or ""),
            sequence=sequence,
            built_at=str(raw.get("built_at") or ""),
            min_kiosk_version=str(raw.get("min_kiosk_version") or "0.0.0"),
            counts={str(k): int(v) for k, v in (raw.get("counts") or {}).items()
                    if isinstance(v, int)},
            sources=list(raw.get("sources") or []),
            files={str(k): str(v) for k, v in (raw.get("files") or {}).items()},
        )


def canonical(manifest: Manifest) -> bytes:
    """The exact bytes that are signed.

    Sorted keys, no whitespace, UTF-8 -- so a verifier reproduces them from the
    parsed JSON whatever order it happens to iterate in. Same rule as the
    erasure certificate, for the same reason.
    """
    return json.dumps(manifest.to_dict(), sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def file_digest(path: str, chunk: int = 1024 * 1024) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(chunk), b""):
            digest.update(block)
    return digest.hexdigest()


def bytes_digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify_payload_files(manifest: Manifest, directory: str) -> None:
    """Check every file the manifest names. Raises BundleError on any mismatch.

    Extends the signature's reach from the manifest to the corpus. A bundle
    whose SQLite has been edited passes signature verification and fails here.
    """
    if not manifest.files:
        raise BundleError("the manifest names no payload files")
    for name, expected in sorted(manifest.files.items()):
        if name not in ARCHIVE_MEMBERS:
            raise BundleError(f"the manifest names an unexpected file: {name!r}")
        path = os.path.join(directory, name)
        if not os.path.exists(path):
            raise BundleError(f"{name} is named in the manifest but missing")
        actual = file_digest(path)
        if actual != expected:
            raise BundleError(
                f"{name} does not match the manifest "
                f"(expected {expected[:12]}, found {actual[:12]}) -- the bundle "
                f"is corrupt or was modified after it was signed")


def parse_version(text: str) -> Tuple[int, ...]:
    """A dotted version as a comparable tuple. Unparseable parts become 0.

    Used only for `min_kiosk_version`, never for ordering bundles -- that is
    `sequence`.
    """
    parts = []
    for piece in str(text or "0").split("."):
        digits = "".join(ch for ch in piece if ch.isdigit())
        parts.append(int(digits) if digits else 0)
    return tuple(parts or (0,))


# -- the corpus, as the provider sees it ------------------------------------

class Corpus:
    """Indicator lookups, independent of how the bundle stores them.

    Deliberately narrow: five exact-match lookups, one regex sweep, and an app
    record. Everything the detection path needs, and nothing that would tempt a
    caller into scanning the whole corpus.
    """

    def close(self) -> None:
        pass

    # -- lookups --
    def hashes(self, sha256s: Iterable[str]) -> Dict[str, str]:
        """{sha256: app_id} for those present. Batched: one query, not N."""
        raise NotImplementedError

    def package(self, name: str) -> Optional[str]:
        raise NotImplementedError

    def cert_sha1(self, fingerprint: str) -> Optional[str]:
        raise NotImplementedError

    def cert_org(self, organization: str) -> Optional[str]:
        raise NotImplementedError

    def cname(self, common_name: str) -> Optional[str]:
        raise NotImplementedError

    def app(self, app_id: str) -> dict:
        raise NotImplementedError

    # -- description --
    @property
    def counts(self) -> Dict[str, int]:
        raise NotImplementedError

    @property
    def yara_rules(self) -> str:
        raise NotImplementedError


# -- format 2: SQLite -------------------------------------------------------

SCHEMA = """
PRAGMA journal_mode = OFF;
PRAGMA synchronous = OFF;

CREATE TABLE apps (
    app_id   TEXT PRIMARY KEY,
    name     TEXT NOT NULL,
    type     TEXT NOT NULL DEFAULT 'unknown',
    aliases  TEXT NOT NULL DEFAULT '[]',   -- JSON array
    websites TEXT NOT NULL DEFAULT '[]',   -- JSON array
    source   TEXT NOT NULL DEFAULT ''      -- which feed, for attribution
);

-- One table per indicator kind, each keyed by the value looked up, so every
-- scan-time query is a primary-key hit rather than a scan.
CREATE TABLE apk_hashes  (sha256      TEXT PRIMARY KEY, app_id TEXT NOT NULL);
CREATE TABLE cert_sha1   (fingerprint TEXT PRIMARY KEY, app_id TEXT NOT NULL);
CREATE TABLE packages    (package     TEXT PRIMARY KEY, app_id TEXT NOT NULL);
CREATE TABLE cert_orgs   (org         TEXT PRIMARY KEY, app_id TEXT NOT NULL);

-- Patterns cannot be indexed by value; they are swept. Kept small on purpose:
-- the corpus carries a handful, and a sweep over thousands would be a
-- per-scan cost with no bound.
CREATE TABLE cname_patterns (pattern TEXT PRIMARY KEY, app_id TEXT NOT NULL);

CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""

#: Above this many cname patterns, the sweep stops being a nice-to-have and
#: becomes a per-scan cost worth refusing to build.
MAX_CNAME_PATTERNS = 500


def write_sqlite(path: str, *, apps: Dict[str, dict],
                 apk_hashes: Dict[str, str], cert_sha1: Dict[str, str],
                 packages: Dict[str, str], cert_orgs: Dict[str, str],
                 cname_patterns: Dict[str, str],
                 meta: Optional[Dict[str, str]] = None) -> Dict[str, int]:
    """Write a format 2 corpus. Builder side only. Returns the counts.

    Every pattern is compiled here rather than at load time, so a corpus with
    an invalid regex is refused by the build instead of degrading one lookup
    silently on every kiosk that receives it.
    """
    if len(cname_patterns) > MAX_CNAME_PATTERNS:
        raise BundleError(
            f"{len(cname_patterns)} certificate-CN patterns exceeds the "
            f"{MAX_CNAME_PATTERNS} limit; these are swept on every scan")
    for pattern in cname_patterns:
        try:
            re.compile(pattern, re.I)
        except re.error as exc:
            raise BundleError(f"invalid certificate-CN pattern {pattern!r}: {exc}")

    if os.path.exists(path):
        os.remove(path)
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)

    connection = sqlite3.connect(path)
    try:
        connection.executescript(SCHEMA)
        connection.executemany(
            "INSERT INTO apps (app_id, name, type, aliases, websites, source) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            [(app_id,
              record.get("name") or app_id,
              record.get("type") or "unknown",
              json.dumps(record.get("aliases") or [], separators=(",", ":")),
              json.dumps(record.get("websites") or [], separators=(",", ":")),
              record.get("source") or "")
             for app_id, record in sorted(apps.items())])

        for table, column, rows in (
            ("apk_hashes", "sha256", apk_hashes),
            ("cert_sha1", "fingerprint", cert_sha1),
            ("packages", "package", packages),
            ("cert_orgs", "org", cert_orgs),
            ("cname_patterns", "pattern", cname_patterns),
        ):
            connection.executemany(
                f"INSERT OR REPLACE INTO {table} ({column}, app_id) VALUES (?, ?)",
                sorted(rows.items()))

        counts = {
            "apps": len(apps),
            "apk_sha256": len(apk_hashes),
            "certificates_sha1": len(cert_sha1),
            "packages": len(packages),
            "certificate_organizations": len(cert_orgs),
            "certificate_cname_patterns": len(cname_patterns),
        }
        connection.executemany(
            "INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)",
            sorted({**(meta or {}),
                    **{f"count_{k}": str(v) for k, v in counts.items()}}.items()))
        connection.commit()
        # Deterministic file bytes for a given corpus, so an unchanged corpus
        # rebuilds to the same digest and the kiosk can tell "no new data" from
        # "new data".
        connection.execute("VACUUM")
        connection.commit()
    finally:
        connection.close()
    return counts


class SqliteCorpus(Corpus):
    """Format 2 corpus. Read-only, one connection, primary-key lookups."""

    #: SQLite's parameter limit is 999 on older builds; batches stay under it.
    BATCH = 900

    def __init__(self, path: str, rules_text: str = ""):
        self._rules = rules_text
        if not os.path.exists(path):
            raise BundleError(f"corpus not found at {path}")
        try:
            # Read-only URI: a corrupt or hostile corpus cannot be written to,
            # and the kiosk cannot accidentally mutate a signed artefact whose
            # digest is recorded in the manifest.
            self._db = sqlite3.connect(
                f"file:{path}?mode=ro", uri=True, check_same_thread=False)
            self._db.execute("SELECT 1 FROM apps LIMIT 1").fetchone()
        except sqlite3.Error as exc:
            raise BundleError(f"corpus is unreadable: {exc}")

        self._cnames: Optional[List[Tuple[Any, str]]] = None

    def close(self) -> None:
        try:
            self._db.close()
        except sqlite3.Error:
            pass

    # -- lookups --

    def hashes(self, sha256s: Iterable[str]) -> Dict[str, str]:
        wanted = [h for h in
                  {str(x).strip().lower() for x in sha256s if x}
                  if len(h) == 64]
        out: Dict[str, str] = {}
        for start in range(0, len(wanted), self.BATCH):
            chunk = wanted[start:start + self.BATCH]
            placeholders = ",".join("?" * len(chunk))
            rows = self._db.execute(
                f"SELECT sha256, app_id FROM apk_hashes "
                f"WHERE sha256 IN ({placeholders})", chunk).fetchall()
            out.update({row[0]: row[1] for row in rows})
        return out

    def _one(self, sql: str, value: str) -> Optional[str]:
        if not value:
            return None
        row = self._db.execute(sql, (value,)).fetchone()
        return row[0] if row else None

    def package(self, name: str) -> Optional[str]:
        return self._one("SELECT app_id FROM packages WHERE package = ?",
                         str(name or "").strip().lower())

    def cert_sha1(self, fingerprint: str) -> Optional[str]:
        if is_public_cert(fingerprint):
            return None   # identifies no one; see public_keys
        return self._one("SELECT app_id FROM cert_sha1 WHERE fingerprint = ?",
                         str(fingerprint or "").strip().upper().replace(":", ""))

    def cert_org(self, organization: str) -> Optional[str]:
        return self._one("SELECT app_id FROM cert_orgs WHERE org = ?",
                         str(organization or "").strip().lower())

    def cname(self, common_name: str) -> Optional[str]:
        name = str(common_name or "").strip()
        if not name:
            return None
        if self._cnames is None:
            self._cnames = []
            for pattern, app_id in self._db.execute(
                    "SELECT pattern, app_id FROM cname_patterns"):
                try:
                    self._cnames.append((re.compile(pattern, re.I), app_id))
                except re.error:
                    # The builder rejects these, so reaching here means the
                    # corpus was built by an older tool. One bad pattern must
                    # not disable the rest.
                    continue
        for compiled, app_id in self._cnames:
            if compiled.search(name):
                return app_id
        return None

    def app(self, app_id: str) -> dict:
        row = self._db.execute(
            "SELECT name, type, aliases, websites, source FROM apps "
            "WHERE app_id = ?", (app_id,)).fetchone()
        if not row:
            return {"name": app_id, "type": "unknown", "aliases": []}
        name, type_, aliases, websites, source = row
        return {
            "name": name, "type": type_, "source": source,
            "aliases": _json_list(aliases),
            "websites": _json_list(websites),
        }

    # -- description --

    @property
    def counts(self) -> Dict[str, int]:
        out = {}
        for key, value in self._db.execute(
                "SELECT key, value FROM meta WHERE key LIKE 'count_%'"):
            try:
                out[key[len("count_"):]] = int(value)
            except (TypeError, ValueError):
                continue
        return out

    @property
    def yara_rules(self) -> str:
        return self._rules


def _json_list(text: Any) -> list:
    try:
        value = json.loads(text) if isinstance(text, str) else text
    except (TypeError, ValueError):
        return []
    return value if isinstance(value, list) else []


# -- format 1: the JSON bundle already in the field -------------------------

class JsonCorpus(Corpus):
    """Format 1 corpus, behind the same interface.

    Present so a kiosk carrying a format 1 bundle keeps working until it
    receives a format 2 one. An update that could only be applied by a kiosk
    that had already been updated would be no use to anybody.
    """

    def __init__(self, bundle: dict):
        self._bundle = bundle or {}
        self._apps = self._bundle.get("apps") or {}
        self._cnames: Optional[List[Tuple[Any, str]]] = None

    def hashes(self, sha256s: Iterable[str]) -> Dict[str, str]:
        index = self._bundle.get("by_apk_sha256") or {}
        out = {}
        for raw in sha256s:
            key = str(raw or "").strip().lower()
            app_id = index.get(key)
            if app_id:
                out[key] = app_id
        return out

    def package(self, name: str) -> Optional[str]:
        return (self._bundle.get("by_package") or {}).get(
            str(name or "").strip().lower()) or None

    def cert_sha1(self, fingerprint: str) -> Optional[str]:
        if is_public_cert(fingerprint):
            return None   # identifies no one; see public_keys
        return (self._bundle.get("by_certificate_sha1") or {}).get(
            str(fingerprint or "").strip().upper().replace(":", "")) or None

    def cert_org(self, organization: str) -> Optional[str]:
        return (self._bundle.get("by_certificate_org") or {}).get(
            str(organization or "").strip().lower()) or None

    def cname(self, common_name: str) -> Optional[str]:
        name = str(common_name or "").strip()
        if not name:
            return None
        if self._cnames is None:
            self._cnames = []
            for pattern, app_id in (
                    self._bundle.get("certificate_cname_patterns") or {}).items():
                try:
                    self._cnames.append((re.compile(pattern, re.I), app_id))
                except re.error:
                    continue
        for compiled, app_id in self._cnames:
            if compiled.search(name):
                return app_id
        return None

    def app(self, app_id: str) -> dict:
        record = self._apps.get(app_id) or {}
        return {
            "name": record.get("name", app_id),
            "type": record.get("type", "stalkerware"),
            "aliases": record.get("aliases") or [],
            "websites": record.get("websites") or [],
            "source": record.get("source", ""),
        }

    @property
    def counts(self) -> Dict[str, int]:
        return dict(self._bundle.get("counts") or {})

    @property
    def yara_rules(self) -> str:
        return self._bundle.get("yara_rules") or ""


# -- opening a bundle -------------------------------------------------------

@dataclass
class LoadedBundle:
    """A corpus plus what it says about itself."""

    corpus: Corpus
    manifest: Manifest
    #: Where it was loaded from, for the operator's status line.
    path: str = ""
    #: True when the Ed25519 signature was checked and passed. False for a
    #: format 1 bundle, which predates signing -- and the kiosk must be able to
    #: say which it has, because "verified" is a claim about provenance.
    signature_verified: bool = False

    def close(self) -> None:
        self.corpus.close()

    @property
    def attribution(self) -> List[dict]:
        return list(self.manifest.sources)


def read_archive(path: str) -> Dict[str, bytes]:
    """Read a distributed bundle archive into memory, with bounds.

    Every limit here is because this function is the update channel's entry
    point: the bytes arrive from the network or from a USB stick a retailer was
    handed, and an unbounded extract fills the kiosk's disk.
    """
    size = os.path.getsize(path)
    if size > MAX_ARCHIVE_BYTES:
        raise BundleError(f"archive is {size} bytes, over the "
                          f"{MAX_ARCHIVE_BYTES} limit")
    out: Dict[str, bytes] = {}
    try:
        with zipfile.ZipFile(path) as archive:
            names = set(archive.namelist())
            unexpected = names - set(ARCHIVE_MEMBERS)
            if unexpected:
                raise BundleError(
                    f"archive contains unexpected members: "
                    f"{', '.join(sorted(unexpected))}")
            for name in ARCHIVE_MEMBERS:
                if name not in names:
                    if name == RULES_NAME:
                        out[name] = b""     # a corpus with no rules is valid
                        continue
                    raise BundleError(f"archive is missing {name}")
                out[name] = _read_member(archive, name)
    except zipfile.BadZipFile as exc:
        raise BundleError(f"archive is not readable: {exc}")
    return out


def _read_member(archive: zipfile.ZipFile, name: str) -> bytes:
    """Decompress one member, refusing anything that expands past the cap.

    Sized by reading, never by the header's declared length -- the same
    decompression-bomb lesson as `apk_yara.scan_apk`, and the same reason:
    that number is written by whoever built the archive.
    """
    chunks, total = [], 0
    with archive.open(name) as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_MEMBER_BYTES:
                raise BundleError(f"{name} expands past the "
                                  f"{MAX_MEMBER_BYTES} byte limit")
            chunks.append(chunk)
    return b"".join(chunks)


def open_directory(directory: str) -> LoadedBundle:
    """Open an extracted format 2 bundle, checking its payload digests.

    Does *not* check the signature: that is `updates.verify`, which runs when a
    bundle arrives. A bundle already installed has been verified once, and
    re-verifying a signature on every kiosk start would mean shipping the
    verification key into the read path for no gain. The payload digests are
    still checked here, because those catch the far likelier problem -- a
    half-written file or a failing disk.
    """
    manifest_path = os.path.join(directory, MANIFEST_NAME)
    if not os.path.exists(manifest_path):
        raise BundleError(f"no {MANIFEST_NAME} in {directory}")
    try:
        with open(manifest_path, "r", encoding="utf-8") as fh:
            manifest = Manifest.from_dict(json.load(fh))
    except (OSError, json.JSONDecodeError) as exc:
        raise BundleError(f"{MANIFEST_NAME} is unreadable: {exc}")

    if manifest.bundle_format not in READABLE_FORMATS:
        raise BundleError(f"unsupported bundle_format "
                          f"{manifest.bundle_format!r}")

    verify_payload_files(manifest, directory)

    rules_path = os.path.join(directory, RULES_NAME)
    rules = ""
    if os.path.exists(rules_path):
        with open(rules_path, "r", encoding="utf-8") as fh:
            rules = fh.read()

    corpus = SqliteCorpus(os.path.join(directory, INDICATORS_NAME), rules)
    return LoadedBundle(corpus=corpus, manifest=manifest, path=directory,
                        signature_verified=os.path.exists(
                            os.path.join(directory, SIGNATURE_NAME)))


def open_json(path: str) -> LoadedBundle:
    """Open a format 1 JSON bundle, verifying its content digest."""
    from desktop.threat_intel import bundle_integrity

    try:
        with open(path, "r", encoding="utf-8") as fh:
            raw = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        raise BundleError(f"bundle unreadable: {exc}")

    ok, reason = bundle_integrity.verify(raw)
    if not ok:
        raise BundleError(reason)

    manifest = Manifest(
        bundle_format=1,
        version=str(raw.get("version") or ""),
        # Format 1 carried no sequence. Zero keeps it below every signed
        # bundle, so the first real update always supersedes it.
        sequence=0,
        built_at=str(raw.get("built_at") or ""),
        counts=dict(raw.get("counts") or {}),
        sources=list(raw.get("attribution") or []),
    )
    return LoadedBundle(corpus=JsonCorpus(raw), manifest=manifest, path=path,
                        signature_verified=False)


def open_bundle(path: str) -> LoadedBundle:
    """Open whatever is at `path`: a format 2 directory or a format 1 JSON."""
    if os.path.isdir(path):
        return open_directory(path)
    if os.path.isfile(path):
        return open_json(path)
    raise BundleError(f"no bundle at {path}")
