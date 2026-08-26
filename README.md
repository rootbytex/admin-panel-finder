# Admin Panel Finder

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![GitHub](https://img.shields.io/badge/github-rootbytex%2Fadmin--panel-finder-181717.svg)](https://github.com/rootbytex/admin-panel-finder)

**Owner:** [rootbytex](https://github.com/rootbytex)

Authorized **admin / login / CMS panel finder** for bug-bounty and pentest work. Discovers admin, login, WordPress, cPanel, Plesk, webmail and similar surfaces on an in-scope domain using DNS plus safe **GET/HEAD** only.

Works on **Windows**, **Linux**, **Termux**, and **macOS** (Python 3.10+). ASCII TUI so Windows `cmd.exe` does not print garbage.

It is not an exploit framework. It does not brute-force credentials, spray passwords, bypass auth, or send exploits.

## Authorized use only

Run only against assets you own or that a written engagement puts in scope.

Out-of-scope hostnames are recorded and **not** probed.

## Features

- DNS wordlist discovery (`wordlists/subdomains.txt`), `www`, optional crt.sh
- Hosting control-panel ports on every host (cPanel/WHM, Plesk, DirectAdmin, Webmin, Hestia, CyberPanel, …)
- Path discovery (`wordlists/admin_paths.txt`) with CMS-adaptive extra paths
- Soft-404 filtering, HTML/JS hints, confidence scoring
- Live HUD (disable with `--plain` / `ADMINFINDER_PLAIN`)
- Reports under `results/<domain>/`

## Install

```bash
git clone https://github.com/rootbytex/admin-panel-finder.git
cd admin-panel-finder
pip install -r requirements.txt
```

## Usage

```bash
python main.py
```

Menu:

```text
  [1]  Tarama baslat
  [2]  Sonuclari goruntule
  [3]  Komut ayarlari
  [0]  Cikis
```

**[1] Tarama baslat** asks for the domain (speed lives under **[3]**):

```text
  ornek: example.com   site.com   universite.edu.tr
  target: example.com
```

Accepted: `example.com`, `https://www.example.com/about`, `universite.edu.tr`  
Rejected: numbers, IPs, names without a TLD (`instagram`), names with no DNS A/AAAA.

**[3] Komut ayarlari** stores speed (`normal` / `hizli` / `dikkatli`), verbose, resume, admin-only hosts, skip CDN. Saved to `config/user_settings.json` (local, not committed).

Direct scan:

```bash
python main.py example.com
python main.py example.com --plain
python main.py example.com -v
python main.py --help
```

Useful flags:

| Flag | Meaning |
| --- | --- |
| `--plain` / `-q` | No animated TUI (CI / logs) |
| `--json` | Findings JSON on stdout |
| `--full-ports` | Also probe extra high-value ports (Grafana, Jenkins, …) |
| `--resume` | Skip hosts already in `results/<domain>/state.json` |
| `--only-admin-hosts` | Apex / www plus admin-like hostnames |
| `--exclude-cdn` | Skip cdn / static / img hosts |
| `--no-ct` / `--no-wayback` | Disable crt.sh or Wayback path discovery |

Path brute does not stop on consecutive soft-404s. HTTPS is preferred; if the apex 301s to `www`, paths run on `www`.

## Layout

```text
main.py              entry point
adminfinder/         scanner package
wordlists/           subdomains.txt, admin_paths.txt
config/              cms.json, panels.json, fingerprints.json
requirements.txt
LICENSE
```

## Reports

Written under `results/<domain>/`:

| File | Contents |
| --- | --- |
| `admin_panels.txt` / `.json` / `.csv` | Findings |
| `report.html` | HTML report |
| `all.txt` | Every request |
| `200.txt`, `403.txt`, `SOFT404.txt`, … | Split by status |
| `discovered_hosts.txt` | In-scope hosts including subdomains |
| `open_services.txt` | Open ports / services |
| `out_of_scope.txt` | Discovered out of scope |
| `summary.json` | Scan summary |
| `errors.log` | Warnings and errors |

## License

MIT © [rootbytex](https://github.com/rootbytex) — see [LICENSE](LICENSE).
