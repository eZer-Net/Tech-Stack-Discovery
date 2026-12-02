#!/usr/bin/env python3
"""Build the offline package fingerprint catalog from local public distributions.

The npm source is a cacache directory, normally ~/.npm/_cacache. The importer
reads official registry archive entries and checks the cached SHA-512 before
reading their manifests or files. Archive contents are never extracted or run.

An optional Debian-family system source uses only files and package metadata
verified against local dpkg installation records.

Usage: python tools/import_fingerprint_packages.py --help
"""
from __future__ import annotations

import argparse
import base64
import binascii
from collections import defaultdict
from dataclasses import dataclass
import gzip
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import tarfile
from typing import Any
import zlib


ROOT = Path(__file__).resolve().parents[1]
REGISTRY = "https://registry.npmjs.org"
CACHE_KEY_PREFIX = "make-fetch-happen:request-cache:"
NAME = re.compile(r"(?:@[a-z0-9][a-z0-9._~-]*/)?[a-z0-9][a-z0-9._~-]{0,213}")
VERSION = re.compile(
    r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
    r"(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
)
SAFE_PATH = re.compile(r"[A-Za-z0-9._@+~-]+(?:/[A-Za-z0-9._@+~-]+)*")
CACHE_BUCKET = re.compile(r"[0-9a-f]{64}")
DPKG_PACKAGE = re.compile(r"[a-z0-9][a-z0-9+.-]+")
DPKG_CHECKSUM = re.compile(r"([0-9a-f]{32})  (usr/share/nodejs/\S+)")
NODE_PATH = "usr/share/nodejs/"
DISTRO_TRACKER = {
    "debian": "https://tracker.debian.org/pkg/",
    "kali": "https://pkg.kali.org/pkg/",
    "ubuntu": "https://launchpad.net/ubuntu/+source/",
}

MAX_INDEX_BYTES = 1 * 1024 * 1024
MAX_ARCHIVE_BYTES = 24 * 1024 * 1024
MAX_TAR_BYTES = 96 * 1024 * 1024
MAX_TAR_ENTRIES = 10_000
MAX_MANIFEST_BYTES = 256 * 1024
MAX_DPKG_METADATA_BYTES = 16 * 1024 * 1024
MIN_ASSET_BYTES = 512
MAX_ASSET_BYTES = 8 * 1024 * 1024
MAX_FILES_PER_RELEASE = 24

ASSET_SUFFIXES = {".js", ".mjs", ".cjs", ".css"}
DIST_DIRS = {"build", "bundle", "bundles", "dist", "esm", "es", "umd", "cjs"}
IGNORED_DIRS = {
    "__tests__", "benchmark", "benchmarks", "coverage", "demo", "demos", "docs",
    "example", "examples", "fixture", "fixtures", "node_modules", "sample", "samples",
    "spec", "specs", "test", "tests", "third_party", "vendor", "vendors",
}
LICENSE_IDS = frozenset("""
    0BSD AFL-2.1 AFL-3.0 AGPL-3.0-only AGPL-3.0-or-later Apache-1.1 Apache-2.0
    Artistic-2.0 BSD-2-Clause BSD-2-Clause-Patent BSD-3-Clause BSD-3-Clause-Clear
    BSL-1.0 BlueOak-1.0.0 CC-BY-3.0 CC-BY-4.0 CC-BY-SA-3.0 CC-BY-SA-4.0
    CC0-1.0 EPL-1.0 EPL-2.0 EUPL-1.2 GPL-2.0 GPL-2.0+ GPL-2.0-only GPL-2.0-or-later
    GPL-3.0 GPL-3.0+ GPL-3.0-only GPL-3.0-or-later ISC LGPL-2.1 LGPL-2.1+
    LGPL-2.1-only LGPL-2.1-or-later LGPL-3.0-only LGPL-3.0-or-later MIT MIT-0 MPL-1.1
    MPL-2.0 MS-PL OFL-1.1 PSF-2.0 Python-2.0 Unlicense UPL-1.0 WTFPL Zlib
""".split())
LICENSE_TOKEN = re.compile(r"\(|\)|[A-Za-z0-9][A-Za-z0-9.+-]*")


@dataclass(frozen=True)
class Release:
    name: str
    version: str
    license: str
    origin: str
    source: str
    files: dict[str, tuple[int, str]]


def read_bounded(path: Path, limit: int, root: Path) -> bytes | None:
    try:
        if not path.resolve(strict=True).is_relative_to(root) or not path.is_file():
            return None
        with path.open("rb") as stream:
            data = stream.read(limit + 1)
    except (OSError, RuntimeError):
        return None
    return data if len(data) <= limit else None


def json_object(data: bytes | None) -> dict[str, Any] | None:
    if data is None:
        return None
    try:
        result = json.loads(data)
    except (ValueError, RecursionError):
        return None
    return result if isinstance(result, dict) else None


def known_license(value: object) -> str | None:
    if not isinstance(value, str) or not 0 < len(value) <= 128:
        return None
    tokens = LICENSE_TOKEN.findall(value)
    if "".join(tokens) != "".join(value.split()):
        return None
    depth = 0
    needs_id = True
    for token in tokens:
        if token == "(" and needs_id:
            depth += 1
        elif token == ")" and depth and not needs_id:
            depth -= 1
        elif token in LICENSE_IDS and needs_id:
            needs_id = False
        elif token in {"OR", "AND"} and not needs_id:
            needs_id = True
        else:
            return None
    return value.strip() if not depth and not needs_id else None


def package_identity(manifest: dict[str, Any]) -> tuple[str, str, str] | None:
    name = manifest.get("name")
    version = manifest.get("version")
    license_id = known_license(manifest.get("license"))
    if (
        not isinstance(name, str)
        or len(name) > 160
        or not NAME.fullmatch(name)
        or not isinstance(version, str)
        or len(version) > 80
        or not VERSION.fullmatch(version)
        or license_id is None
    ):
        return None
    return name, version, license_id


def safe_relative(value: str) -> str | None:
    if not 0 < len(value) <= 240 or not SAFE_PATH.fullmatch(value):
        return None
    return value if all(part not in {".", ".."} for part in value.split("/")) else None


def entry_points(manifest: dict[str, Any]) -> set[str]:
    declared = [manifest.get(key) for key in ("main", "module", "browser", "style", "unpkg", "jsdelivr", "exports")]
    entries = set()
    while declared:
        value = declared.pop()
        if isinstance(value, str):
            relative = safe_relative(value.removeprefix("./"))
            if relative is not None:
                entries.add(relative)
                if not PurePosixPath(relative).suffix:
                    entries.update({relative + ".js", relative + "/index.js"})
        elif isinstance(value, dict):
            declared.extend(value.values())
        elif isinstance(value, list):
            declared.extend(value)
    if manifest.get("main") is None:
        entries.add("index.js")
    return entries


def asset_priority(path: str, package: str, entries: set[str]) -> int | None:
    parts = path.split("/")
    filename = PurePosixPath(parts[-1])
    if filename.suffix not in ASSET_SUFFIXES or any(part.lower() in IGNORED_DIRS for part in parts[:-1]):
        return None
    if filename.stem.endswith((".test", ".spec")):
        return None
    if path in entries:
        return 0
    product = package.rsplit("/", 1)[-1]
    if len(parts) == 1 and filename.stem in {product, product + ".min", product + ".bundle"}:
        return 1
    if len(parts) > 1 and parts[0] in DIST_DIRS:
        return 2 if len(parts) == 2 else 3
    return None


def asset_digest(data: bytes) -> str | None:
    if not MIN_ASSET_BYTES <= len(data) <= MAX_ASSET_BYTES or b"\0" in data:
        return None
    try:
        decoded = data.decode("utf-8-sig")
    except UnicodeError:
        return None
    if not decoded.strip() or any(ord(char) < 32 and char not in "\t\n\r\f" for char in decoded):
        return None
    return hashlib.sha256(data).hexdigest()


def public_cache_response(metadata: dict[str, Any]) -> bool:
    headers = metadata.get("resHeaders")
    cache_control = headers.get("cache-control") if isinstance(headers, dict) else None
    if not isinstance(cache_control, str) or len(cache_control) > 512:
        return False
    directives = {token.partition("=")[0].strip().lower() for token in cache_control.split(",")}
    return "public" in directives and not directives & {"private", "no-store"}


def npm_index(cache: Path):
    index = cache / "index-v5"
    for bucket in sorted(index.glob("*/*/*")):
        bucket_id = "".join(bucket.relative_to(index).parts)
        if not CACHE_BUCKET.fullmatch(bucket_id):
            continue
        contents = read_bounded(bucket, MAX_INDEX_BYTES, cache)
        for line in reversed(contents.splitlines() if contents is not None else []):
            checksum, separator, payload = line.partition(b"\t")
            if not separator or checksum != hashlib.sha1(payload, usedforsecurity=False).hexdigest().encode():
                continue
            entry = json_object(payload)
            key = entry.get("key") if entry else None
            if not isinstance(key, str) or hashlib.sha256(key.encode("utf-8", "surrogatepass")).hexdigest() != bucket_id:
                continue
            url = key.removeprefix(CACHE_KEY_PREFIX)
            metadata = entry.get("metadata")
            if (
                key.startswith(CACHE_KEY_PREFIX + REGISTRY + "/")
                and url.endswith(".tgz")
                and isinstance(metadata, dict)
                and metadata.get("url") == url
                and public_cache_response(metadata)
            ):
                yield url, entry
            # Последняя корректная запись заменяет предыдущую, в том числе при удалении.
            break


def npm_tarball(cache: Path, entry: dict[str, Any]) -> bytes | None:
    integrity = entry.get("integrity")
    size = entry.get("size")
    if not isinstance(integrity, str) or not integrity.startswith("sha512-") or len(integrity) != 95:
        return None
    if type(size) is not int or not 0 < size <= MAX_ARCHIVE_BYTES:
        return None
    try:
        expected = base64.b64decode(integrity[7:], validate=True)
    except (ValueError, binascii.Error):
        return None
    digest = expected.hex()
    path = cache / "content-v2" / "sha512" / digest[:2] / digest[2:4] / digest[4:]
    data = read_bounded(path, size, cache)
    if data is None or len(data) != size or hashlib.sha512(data).digest() != expected:
        return None
    return data


def read_member(archive: tarfile.TarFile, member: tarfile.TarInfo) -> bytes:
    stream = archive.extractfile(member)
    if stream is None:
        raise tarfile.ReadError("Missing archive member")
    with stream:
        return stream.read()


def npm_release(url: str, data: bytes) -> Release | None:
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as stream:
            uncompressed = stream.read(MAX_TAR_BYTES + 1)
        if len(uncompressed) > MAX_TAR_BYTES:
            return None
        with tarfile.open(fileobj=io.BytesIO(uncompressed), mode="r:") as archive:
            members = {}
            seen = set()
            for count, member in enumerate(archive, 1):
                if count > MAX_TAR_ENTRIES:
                    return None
                if member.isdir() and member.name == "package":
                    continue
                relative = safe_relative(member.name.removeprefix("package/"))
                if not member.name.startswith("package/") or relative is None or relative in seen:
                    return None
                seen.add(relative)
                if member.isreg() and not member.issparse():
                    members[relative] = member

            package_json = members.get("package.json")
            if package_json is None or not 0 < package_json.size <= MAX_MANIFEST_BYTES:
                return None
            manifest = json_object(read_member(archive, package_json))
            identity = package_identity(manifest) if manifest else None
            if identity is None:
                return None
            name, version, license_id = identity
            required_url = f"{REGISTRY}/{name}/-/{name.rsplit('/', 1)[-1]}-{version}.tgz"
            if url != required_url:
                return None

            files = {}
            entries = entry_points(manifest)
            for path, member in members.items():
                priority = asset_priority(path, name, entries)
                if priority is None or not MIN_ASSET_BYTES <= member.size <= MAX_ASSET_BYTES:
                    continue
                digest = asset_digest(read_member(archive, member))
                if digest is not None:
                    files[path] = (priority, digest)
            return Release(name, version, license_id, "npm", url, files)
    except (EOFError, OSError, ValueError, tarfile.TarError, zlib.error):
        return None


def npm_releases(cache: Path):
    cache = cache.resolve()
    for url, entry in npm_index(cache):
        data = npm_tarball(cache, entry)
        release = npm_release(url, data) if data is not None else None
        if release is not None and release.files:
            yield release


def dpkg_packages(info: Path):
    raw = read_bounded(info.parent / "status", MAX_DPKG_METADATA_BYTES, info.parent)
    if raw is None:
        return
    for paragraph in raw.decode("utf-8", errors="replace").split("\n\n"):
        fields = dict(line.split(": ", 1) for line in paragraph.splitlines()
                      if line and not line[0].isspace() and ": " in line)
        name = fields.get("Package", "")
        source = fields.get("Source", name).partition(" ")[0]
        architecture = fields.get("Architecture", "")
        if (fields.get("Status") != "install ok installed" or not DPKG_PACKAGE.fullmatch(name)
                or not DPKG_PACKAGE.fullmatch(source) or not DPKG_PACKAGE.fullmatch(architecture)):
            continue
        for suffix in (f":{architecture}", ""):
            path = info / f"{name}{suffix}.md5sums"
            contents = read_bounded(path, MAX_DPKG_METADATA_BYTES, info)
            if contents is not None:
                yield source, contents
                break


def dpkg_checksum_paths(contents: bytes) -> dict[str, str]:
    paths = {}
    for line in contents.decode("utf-8", errors="replace").splitlines():
        match = DPKG_CHECKSUM.fullmatch(line)
        if match is not None:
            checksum, system_path = match.groups()
            path = safe_relative(system_path.removeprefix(NODE_PATH))
            if path is not None:
                if path in paths:
                    return {}
                paths[path] = checksum
    return paths


def dpkg_file(root: Path, path: str, checksum: str, limit: int) -> bytes | None:
    # MD5 берётся из локальной базы dpkg. В каталог попадают только SHA-256.
    data = read_bounded(root / path, limit, root)
    if data is None or hashlib.md5(data, usedforsecurity=False).hexdigest() != checksum:
        return None
    return data


def system_releases(root: Path, dpkg_info: Path, distro: str):
    root = root.resolve()
    dpkg_info = dpkg_info.resolve()
    for source, contents in dpkg_packages(dpkg_info):
        paths = dpkg_checksum_paths(contents)
        if not paths:
            continue
        for manifest_path, checksum in sorted(paths.items()):
            parts = manifest_path.split('/')
            if (parts[-1] != "package.json" or len(parts) != (3 if parts[0].startswith('@') else 2)):
                continue
            data = dpkg_file(root, manifest_path, checksum, MAX_MANIFEST_BYTES)
            manifest = json_object(data)
            identity = package_identity(manifest) if manifest else None
            if identity is None:
                continue
            name, version, license_id = identity
            if name != manifest_path.removesuffix("/package.json"):
                continue
            prefix = name + "/"
            entries = entry_points(manifest)
            files = {}
            for path, checksum in paths.items():
                if not path.startswith(prefix):
                    continue
                relative = path.removeprefix(prefix)
                priority = asset_priority(relative, name, entries)
                if priority is None:
                    continue
                asset = dpkg_file(root, path, checksum, MAX_ASSET_BYTES)
                digest = asset_digest(asset) if asset is not None else None
                if digest is not None:
                    files[relative] = (priority, digest)
            if files:
                yield Release(name, version, license_id, "debian", DISTRO_TRACKER[distro] + source, files)


def catalog_rows(releases: list[Release]) -> list[dict[str, Any]]:
    owners = defaultdict(set)
    for release in releases:
        for path, (_, digest) in release.files.items():
            media = "css" if path.endswith(".css") else "js"
            owners[digest].add((release.name, release.version, media))

    rows = []
    used = set()
    for release in sorted(releases, key=lambda item: (item.name, item.version, item.origin != "npm", item.source)):
        chosen = []
        ranked_files = sorted(release.files.items(), key=lambda item: (item[1][0], item[0]))
        for path, (_, digest) in ranked_files:
            if len(owners[digest]) != 1 or digest in used:
                continue
            chosen.append([path, digest])
            used.add(digest)
            if len(chosen) == MAX_FILES_PER_RELEASE:
                break
        if chosen:
            rows.append({
                "name": release.name,
                "version": release.version,
                "license": release.license,
                "source": release.source,
                "files": sorted(chosen),
                "origin": release.origin,
            })
    return rows


def build_catalog(cache: Path, *, system_root: Path | None = None,
                  dpkg_info: Path = Path("/var/lib/dpkg/info"), distro: str = "debian") -> dict[str, Any]:
    releases = list(npm_releases(cache))
    if system_root is not None:
        releases.extend(system_releases(system_root, dpkg_info, distro))
    return {"schema": 1, "packages": catalog_rows(releases)}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--npm-cache", type=Path, default=Path.home() / ".npm" / "_cacache")
    parser.add_argument("--system-root", type=Path, help="Path to Node.js packages, e.g. /usr/share/nodejs")
    parser.add_argument("--dpkg-info", type=Path, default=Path("/var/lib/dpkg/info"))
    parser.add_argument("--distro", choices=sorted(DISTRO_TRACKER), default="debian")
    parser.add_argument("--output", type=Path, default=ROOT / "config" / "fingerprint_packages.json")
    args = parser.parse_args()
    catalog = build_catalog(args.npm_cache, system_root=args.system_root, dpkg_info=args.dpkg_info,
                            distro=args.distro)
    if not catalog["packages"]:
        parser.error("No eligible public package files found in the selected sources")
    # Одна строка на пакет упрощает обзор обновлений каталога.
    rows = ",\n".join("    " + json.dumps(row, separators=(",", ":")) for row in catalog["packages"])
    args.output.write_text('{"schema":1,"packages":[\n' + rows + "\n]}\n", encoding="utf-8")
    print(f'{len(catalog["packages"])} package releases written to {args.output}')
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
