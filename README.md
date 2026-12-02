# Tech-Stack-Discovery

<img width="1672" height="1003" alt="preview-tech-final" src="https://github.com/user-attachments/assets/8caccc42-ec92-4ebb-aed5-fdd305485651" />



Tech-Stack-Discovery is a cross-platform CLI tool for artifact-first technology fingerprinting of explicitly authorized assets.

The tool accepts Recon reports, manually supplied assets and offline HAR captures. It collects web and service artifacts, identifies technologies and versions using built-in analyzers, fingerprint catalogs and local analysis tools, and correlates evidence into structured JSON for Pentester Dashboard. Diagnostic data and original artifacts are stored separately.

## Quick Start

On macOS (Homebrew) or Debian/Ubuntu (apt), extract the release archive into a clean directory, install the dependencies and launch the application:

```bash
./install.sh
./tech-stack-discovery
```

Docker is also supported. See [Installation](docs/en/installation.md).

## Why This Project Exists

A penetration tester should spend time investigating vulnerabilities rather than manually inspecting fragmented technology fingerprints, package metadata and network responses. Tech-Stack-Discovery combines collection, offline analysis and evidence correlation in a reproducible pipeline, producing technology records linked to the assets under assessment.

Technology observations support further investigation; they are not vulnerability verdicts.

**Automate routine tasks, not thinking. Spend time finding vulnerabilities, not preparing to find them.**

## Documentation

- [English](docs/en/README.md)
- [Русский](docs/ru/README.md)

## Pentester Dashboard

Tech-Stack-Discovery is part of the [Pentester Dashboard](https://github.com/eZer-Net/pentester-dashboard) ecosystem. It complements initial attack surface discovery by identifying technologies associated with known assets and services.

Import `technologies.json` into the Dashboard to associate technologies, versions and supporting evidence with the corresponding assets. See [Output](docs/en/output.md) for the import contract.

## License

Tech-Stack-Discovery is distributed under the [MIT License](LICENSE). Third-party tools and fingerprint sources are governed by their respective licenses; see [Third-Party Notices](THIRD_PARTY_NOTICES.md).
