# Installation

## 1. Platforms and requirements

Python 3.10+; macOS with Homebrew or Debian/Ubuntu with apt. Linux installation requires root or sudo for system packages. Docker provides a Linux alternative. Native Windows installation is not provided. Installation needs network access to package repositories and tool sources.

## 2. macOS and Linux

From the extracted repository root:

```bash
./install.sh
./tech-stack-discovery
```

macOS installs Python, Nmap, Retire.js and Syft with Homebrew. Linux installs Python, venv, Nmap, CA certificates, Node.js and npm via apt; the installer can bootstrap local Node 22 when needed. Both create `.venv`, install `requirements.txt` and check/install required tools. Runtime tools may be placed in `bin/`; they are not shipped with the source archive.

## 3. Docker

```bash
docker build -t tech-stack-discovery .
docker run --rm -it -v "$PWD/Results:/app/Results" tech-stack-discovery
```

The image uses Python 3.12 and Node 22, installs Nmap and required tools, and defaults to `--help` if no arguments are supplied. For interactive use, pass an explicit asset or input option; for example, use the commands in [CLI](cli.md). Mount input files read-only and the results directory writable.

## 4. First run and readiness

```bash
./tech-stack-discovery --version
./tech-stack-discovery --check-tools
./tech-stack-discovery --help
```

Retire.js, Syft and Nmap must be available for normal live startup. The launcher prefers `.venv/bin/python`, otherwise `python3`, unless overridden. HAR mode bypasses live tool readiness.

## 5. Updates and troubleshooting

Install into a clean directory and retain private results separately. If readiness fails, check Python dependencies and tool installation; run `./install.sh` or `./tech-stack-discovery --check-tools --install-missing --require-all-tools`. For certificate issues use a trusted PEM CA bundle in configuration. Do not disable platform security globally. See [CLI](cli.md) and [Output](output.md).

## 6. Licensing

[MIT License](../../LICENSE) · [Third-party notices](../../THIRD_PARTY_NOTICES.md).
