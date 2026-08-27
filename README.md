# Admin Panel Finder

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![GitHub stars](https://img.shields.io/github/stars/rootbytex/admin-panel-finder?style=social)](https://github.com/rootbytex/admin-panel-finder)
[![Authorized recon](https://img.shields.io/badge/use-authorized%20targets%20only-red.svg)](SECURITY.md)

**Admin Panel Finder** — free **admin panel finder**, **login page finder**, **WordPress admin finder**, **cPanel finder**, **Plesk finder**, and **CMS login scanner** for authorized bug bounty and pentest recon.

Discover **admin panels**, **login panels**, **wp-admin**, **wp-login.php**, **Joomla administrator**, **Drupal user/login**, **phpMyAdmin**, **Webmin**, **Grafana**, **Jenkins**, and **GitLab** on an **in-scope** domain using DNS plus safe **GET/HEAD** only.

**Owner:** [rootbytex](https://github.com/rootbytex)  
**Repository:** [github.com/rootbytex/admin-panel-finder](https://github.com/rootbytex/admin-panel-finder)

Works on **Windows**, **Linux**, **Termux**, and **macOS** (Python 3.10+). ASCII TUI so Windows `cmd.exe` stays readable.

Not an exploit framework. No password brute-force, no credential stuffing, no 403 bypass, no payloads.

## Authorized use only

Run only against systems you own or that a written engagement puts in scope.

Out-of-scope hosts are logged and **never** probed. Search-engine hits are **candidates only**.

## Why this admin panel finder

- Framework-aware paths: if `/admin` is 404, still try `/index.php/admin` when CodeIgniter is detected
- Login-form and favicon fingerprinting with evidence, not status-code-only guesses
- Unique CMS / panel / framework wordlists (no copy-paste duplicates)
- First launch: full banner, then **language** (Türkçe / English). Change it later in Settings
- Menu item **Clean upgrade**: when a clean release is on GitHub it installs itself — you do not babysit git

## Install

```bash
git clone https://github.com/rootbytex/admin-panel-finder.git
cd admin-panel-finder
pip install -r requirements.txt
python main.py
```

## Usage

```bash
python main.py
```

First screen shows the **ADMIN FINDER** banner, then language. Main menu:

```text
  [1]  Start scan
  [2]  View results
  [3]  Scan settings
  [4]  Clean upgrade (GitHub)
  [5]  Language
  [0]  Exit
```

Direct scan:

```bash
python main.py example.com
python main.py example.com --plain
python main.py example.com -v
python main.py --help
```

| Flag | Meaning |
| --- | --- |
| `--plain` / `-q` | No animated TUI |
| `--json` | Findings JSON on stdout |
| `--full-ports` | Extra high-value ports |
| `--resume` | Skip finished hosts |
| `--only-admin-hosts` | Apex / www plus admin-like names |
| `--exclude-cdn` | Skip cdn / static / img |
| `--no-ct` / `--no-wayback` | Disable crt.sh or Wayback |
| `--framework-detection` | CMS/framework extra paths (default on) |
| `--favicon-fingerprint` | Favicon hash match (default on) |
| `--search-discovery` | Search-engine candidate discovery |
| `--js-discovery` | HTML/JS endpoint discovery (default on) |
| `--scan-history` | Compare with previous scan |
| `--compare FILE` | Compare against a JSON report |
| `--confidence FILE` | Custom scoring weights |
| `--rate` / `--rate-limit` | Requests per second |
| `--language tr\|en` | UI language |

## Wordlists

```text
wordlists/admin_paths.txt     generic admin/login paths
wordlists/cms/                WordPress, Joomla, Drupal, Magento, …
wordlists/frameworks/         Laravel, CodeIgniter, Django, Flask
wordlists/panels/             cPanel, Plesk, Webmin, phpMyAdmin, …
wordlists/subdomains.txt      DNS labels
```

Each family file holds **product-specific** paths only. Shared `/admin` and `/login` stay in the generic list.

## Reports

Under `results/<domain>/`: `admin_panels.json`, `report.html`, `scan_comparison.json`, `all.txt`, status splits, `summary.json`.

## GitHub topics

`admin-panel-finder` · `login-finder` · `wordpress-admin-finder` · `cpanel-finder` · `plesk` · `phpmyadmin` · `bug-bounty` · `pentest-tools` · `recon` · `osint` · `web-security` · `cms-detection` · `authorized-scanning`

## License

MIT © [rootbytex](https://github.com/rootbytex) — see [LICENSE](LICENSE).
