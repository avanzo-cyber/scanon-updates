# SCANON threat data

Signed weekly threat-data updates for SCANON phone check-up tablets.

- `data` branch: `latest.json` and the one signed bundle it names. Written
  only by the weekly workflow. Tablets read
  `https://raw.githubusercontent.com/<owner>/<repo>/data/latest.json`.
- `main` branch: the workflow and the tool it runs.

A tablet accepts a bundle only if its Ed25519 signature verifies against a key
built into the app, and only if it is newer than everything it has installed.
It keeps the data it shipped with and adds updates on top, so an update can
add detection but never remove it.

## Sources and licences

| Source | Licence |
|---|---|
| [Echap stalkerware-indicators](https://github.com/AssoEchap/stalkerware-indicators) | CC BY 4.0 |
| [ESET malware-ioc](https://github.com/eset/malware-ioc) | BSD 2-Clause |
| [MVT indicators](https://github.com/mvt-project/mvt-indicators) (its own collections) | MIT |
| [Amnesty Tech investigations](https://github.com/AmnestyTech/investigations) | CC BY 2.0 |

Each bundle carries every source's notice, and the BSD and MIT licence texts,
in its manifest. The data was adapted: hashes and package names extracted and
converted to SCANON's format.

## Running by hand

    pip install -r requirements.txt
    python tools/publish_update.py --key <key.pem> --out out --previous out/latest.json
    python tools/verify_published.py out
