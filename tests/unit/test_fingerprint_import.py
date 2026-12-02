import base64
import hashlib
import io
import json
from pathlib import Path
import tarfile
from tempfile import TemporaryDirectory
import unittest

from tools.import_fingerprint_packages import build_catalog


REGISTRY = "https://registry.npmjs.org"
CACHE_PREFIX = "make-fetch-happen:request-cache:"


def source(token):
    return f'export const values = [{", ".join([json.dumps(token)] * 70)}];\n'.encode()


def archive(name, version, files, **manifest):
    metadata = {"name": name, "version": version, "license": "MIT", "main": "index.js"}
    metadata.update(manifest)
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as stream:
        for path, content in [("package/package.json", json.dumps(metadata).encode()), *files]:
            member = tarfile.TarInfo(path)
            member.size = len(content)
            stream.addfile(member, io.BytesIO(content))
    return buffer.getvalue()


def cache_entry(cache, name, version, data, *, url=None, tampered=False, tombstone=False,
                cache_control="public, immutable, max-age=31557600"):
    url = url or f"{REGISTRY}/{name}/-/{name.rsplit('/', 1)[-1]}-{version}.tgz"
    key = CACHE_PREFIX + url
    digest = hashlib.sha512(data).digest()
    digest_hex = digest.hex()
    body = cache / "content-v2" / "sha512" / digest_hex[:2] / digest_hex[2:4] / digest_hex[4:]
    body.parent.mkdir(parents=True, exist_ok=True)
    body.write_bytes(bytes(len(data)) if tampered else data)
    index_hex = hashlib.sha256(key.encode()).hexdigest()
    index = cache / "index-v5" / index_hex[:2] / index_hex[2:4] / index_hex[4:]
    index.parent.mkdir(parents=True, exist_ok=True)
    entry = {
        "key": key,
        "integrity": "sha512-" + base64.b64encode(digest).decode(),
        "size": len(data),
        "metadata": {"url": url, "resHeaders": {"cache-control": cache_control}},
    }
    rows = [entry, {"key": key, "integrity": None}] if tombstone else [entry]
    with index.open("ab") as stream:
        for row in rows:
            payload = json.dumps(row).encode()
            stream.write(b"\n" + hashlib.sha1(payload).hexdigest().encode() + b"\t" + payload)


class FingerprintImportTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.cache = Path(temporary.name) / "_cacache"

    def test_imports_verified_scoped_package_entries_and_dist_assets(self):
        main, export, styles = (source(token) for token in ("public main", "public export", "styles"))
        files = [
            ("package/index.js", main),
            ("package/lib/client.mjs", export),
            ("package/dist/theme.css", styles),
            ("package/dist/short.js", b"short"),
            ("package/dist/vendor/other.js", source("vendor")),
            ("package/dist/test/runner.js", source("test")),
            ("package/dist/binary.js", b"\0" * 800),
            ("package/internal/not-exported.js", source("private")),
            ("package/README.md", source("readme")),
        ]
        data = archive("@scope/widget", "1.2.3", files, exports={"./client": "./lib/client.mjs"})
        cache_entry(self.cache, "@scope/widget", "1.2.3", data)
        self.assertEqual(build_catalog(self.cache), {"schema": 1, "packages": [{
            "name": "@scope/widget",
            "version": "1.2.3",
            "license": "MIT",
            "origin": "npm",
            "source": f"{REGISTRY}/@scope/widget/-/widget-1.2.3.tgz",
            "files": [[path, hashlib.sha256(content).hexdigest()] for path, content in [
                ("dist/theme.css", styles), ("index.js", main), ("lib/client.mjs", export),
            ]],
        }]})

    def test_excludes_conflicting_hashes_across_packages_and_versions(self):
        versions_share = source("shared across versions")
        packages_share = source("shared across packages")
        unique = source("unique to one package version")
        for name, version, additional in [
            ("widget", "1.0.0", [("package/dist/unique.js", unique)]),
            ("widget", "2.0.0", []),
            ("other", "1.0.0", []),
        ]:
            files = [("package/index.js", packages_share), *additional]
            if name == "widget":
                files.append(("package/dist/shared.js", versions_share))
            cache_entry(self.cache, name, version, archive(name, version, files))
        rows = build_catalog(self.cache)["packages"]
        self.assertEqual([(row["name"], row["version"], row["files"]) for row in rows], [
            ("widget", "1.0.0", [["dist/unique.js", hashlib.sha256(unique).hexdigest()]]),
        ])

    def test_excludes_invalid_provenance_and_malformed_archives(self):
        for name, version, data, options in [
            ("forged", "1.0.0", archive("different", "1.0.0", [("package/index.js", source("a"))]), {}),
            ("wrong-version", "1.0.0", archive("wrong-version", "2.0.0", [("package/index.js", source("b"))]), {}),
            ("tampered", "1.0.0", archive("tampered", "1.0.0", [("package/index.js", source("c"))]), {"tampered": True}),
            ("deleted", "1.0.0", archive("deleted", "1.0.0", [("package/index.js", source("d"))]), {"tombstone": True}),
            ("broken", "1.0.0", b"not a tarball", {}),
            ("mirror", "1.0.0", archive("mirror", "1.0.0", [("package/index.js", source("e"))]), {"url": "https://registry.npmjs.org.example/mirror/-/mirror-1.0.0.tgz"}),
            ("@scope/private", "1.0.0", archive("@scope/private", "1.0.0", [("package/index.js", source("private"))]), {"cache_control": "private, max-age=60"}),
            ("unconfirmed", "1.0.0", archive("unconfirmed", "1.0.0", [("package/index.js", source("unknown cache policy"))]), {"cache_control": None}),
            ("unknown", "1.0.0", archive("unknown", "1.0.0", [("package/index.js", source("f"))], license="Unknown"), {}),
            ("duplicate", "1.0.0", archive("duplicate", "1.0.0", [("package/index.js", source("g")), ("package/index.js", source("h"))]), {}),
        ]:
            with self.subTest(name=name):
                cache_entry(self.cache, name, version, data, **options)
        self.assertEqual(build_catalog(self.cache), {"schema": 1, "packages": []})

    def test_imports_only_files_verified_by_the_installed_distribution(self):
        root = self.cache.parent / "usr" / "share" / "nodejs"
        info = self.cache.parent / "var" / "lib" / "dpkg" / "info"
        package = root / "@scope" / "widget"
        (package / "dist").mkdir(parents=True)
        info.mkdir(parents=True)
        (info.parent / "status").write_text(
            "Package: node-widget\nStatus: install ok installed\nSource: node-example (1.0.0-1)\n"
            "Version: 1.0.0-1\nArchitecture: all\n\n", encoding="utf-8",
        )
        declaration = {
            "name": "@scope/widget", "version": "1.0.0", "license": "(MIT OR ISC)", "main": "index.js",
        }
        main = source("verified public module")
        files = {
            "package.json": json.dumps(declaration).encode(),
            "index.js": main,
            "dist/tampered.js": source("not the installed distribution bytes"),
            "dist/untracked.js": source("not owned by the distribution"),
        }
        for path, data in files.items():
            (package / path).write_bytes(data)
        checksums = {
            **files, "dist/tampered.js": source("expected dist bytes"), "dist/outside.js": source("external"),
        }
        del checksums["dist/untracked.js"]
        outside = self.cache.parent / "outside.js"
        outside.write_bytes(checksums["dist/outside.js"])
        (package / "dist" / "outside.js").symlink_to(outside)
        (info / "node-widget.md5sums").write_text("".join(
            f"{hashlib.md5(data, usedforsecurity=False).hexdigest()}  usr/share/nodejs/@scope/widget/{path}\n"
            for path, data in checksums.items()
        ), encoding="utf-8")

        self.assertEqual(build_catalog(self.cache, system_root=root, dpkg_info=info, distro="kali"), {
            "schema": 1, "packages": [{
                "name": "@scope/widget", "version": "1.0.0", "license": "(MIT OR ISC)",
                "origin": "debian", "source": "https://pkg.kali.org/pkg/node-example",
                "files": [["index.js", hashlib.sha256(main).hexdigest()]],
            }],
        })
