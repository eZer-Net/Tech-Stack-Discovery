# Third-party notices

Tech-Stack-Discovery is distributed under the MIT license. Runtime dependencies (HTTPX, h2, Brotli, Zstandard, websockets and their dependencies) and external tools (Nmap, Retire.js, Syft) retain their own licenses and release policies. External tool binaries are absent from this source archive. Review upstream licenses before redistributing binaries or Docker images.

`config/fingerprint_packages.json` contains SHA-256 digests, package identities, versions, relative paths and origin metadata derived from public npm distributions and Kali packages. Package contents are absent. The `license` field records the upstream declaration for the indexed package. Hosted integrations in `config/fingerprints.json` reference public documentation and retain origin and license information for the affected code where applicable.

`config/fingerprints_recog.json` and `config/fingerprints_recog_components.json` contain normalized subsets from the Rapid7 Recog 3.1.37 Ruby gem. Rapid7 retains copyright in the input fingerprints. The catalogs are distributed under BSD-2-Clause and record the source files and digests. [Rapid7 Recog](https://github.com/rapid7/recog), [original copyright notice and license](LICENSE-RECOG)

The optional importer reads Wappalyzer-family and WhatWeb data from a local snapshot. The distribution contains the converter and its own test cases. Generated catalogs record the upstream license labels and notice digests and remain outside the packaged configuration. WappalyzerGo's MIT notice applies to its Go engine. Its updater imports data from the GPL-3.0 HTTP Archive and Enthec catalogs. WhatWeb 0.6.4 and its packaged Ruby plugins are labelled GPL-2.0-or-later by the distribution. [WappalyzerGo engine license](https://github.com/projectdiscovery/wappalyzergo/blob/main/LICENSE.md), [updater sources](https://github.com/projectdiscovery/wappalyzergo/blob/main/cmd/update-fingerprints/main.go), [HTTP Archive license](https://github.com/HTTPArchive/wappalyzer/blob/main/LICENSE), [Enthec license](https://github.com/enthec/webappanalyzer/blob/main/LICENSE), [WhatWeb license](https://github.com/urbanadventurer/WhatWeb/blob/master/LICENSE)

- [HTTPX](https://github.com/encode/httpx)
- [websockets](https://github.com/python-websockets/websockets)
- [Nmap](https://nmap.org/)
- [Retire.js](https://github.com/RetireJS/retire.js)
- [Syft](https://github.com/anchore/syft)
