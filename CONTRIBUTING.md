# Contributing to Admin Panel Finder

Thank you for helping improve this **admin panel finder** / **login page finder**.

**Owner:** [rootbytex](https://github.com/rootbytex)  
**Repository:** [https://github.com/rootbytex/admin-panel-finder](https://github.com/rootbytex/admin-panel-finder)

Please read this file before opening an issue or pull request. A short, clear change is easier to review than a large mixed patch.

---

## 1. Ground rules

This project is **authorized recon only**.

| Allowed | Not allowed |
| --- | --- |
| Unique panel/login **paths** | Exploits, payloads, shells |
| Fingerprints, favicon hashes, confidence weights | 403 / WAF / auth **bypass** |
| GET/HEAD behaviour, TUI, reports, i18n | Password brute-force or credential stuffing |
| Windows / Linux / macOS / Termux fixes | Attack playbooks against third-party sites |
| Docs and GitHub metadata | Duplicate `/admin` `/login` copied into every wordlist |

If a request would help someone attack a site they do not own, it does not belong here.

Also read [SECURITY.md](SECURITY.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

---

## 2. How to run the project locally

**Python 3.10+** on Windows, Linux, macOS, or Termux.

```bash
git clone https://github.com/rootbytex/admin-panel-finder.git
cd admin-panel-finder
python3 -m pip install -r requirements.txt
python3 main.py
```

On Windows, `python` is fine if `python3` is not on `PATH`.

Do not commit:

- `config/user_settings.json` (local language and speed)
- `results/` (scan output)
- `__pycache__/`, `.venv/`, credentials

---

## 3. Ways you can contribute

### Wordlists

- **Generic** paths (`/admin`, `/login`, `/dashboard`, …) go only in `wordlists/admin_paths.txt`.
- **Product-specific** paths go in the matching file:
  - `wordlists/cms/` — WordPress, Joomla, Drupal, Magento, PrestaShop, …
  - `wordlists/frameworks/` — Laravel, CodeIgniter, Django, Flask
  - `wordlists/panels/` — cPanel, Plesk, Webmin, phpMyAdmin, Grafana, …
- One path per line. No comments in the middle of the list unless the file already uses `#` headers.
- Do **not** add a path that already exists in the generic list or in another family file (including `/typo3` vs `/typo3/`).
- Subdomain labels go in `wordlists/subdomains.txt` (host labels only, not URLs).

### Fingerprints and scoring

- Panel signatures: `config/fingerprints.json`, `config/cms.json`, `config/panels.json`
- Favicon hashes: `config/favicons.json`
- Framework URL prefixes: `config/framework_prefixes.json`
- Confidence weights: `config/confidence.json`

Keep JSON valid. Explain in the PR *why* the signature is specific to that product.

### Code

- Stay on **GET/HEAD**. Do not add POST login, fuzzing, or bypass logic.
- Prefer no new pip dependencies. If one is unavoidable, say why and keep it optional when possible (`curl_cffi` / `httpx` are already optional at runtime).
- Cross-platform: no Windows-only paths, no `/usr/bin` hardcoding without a fallback. Use `pathlib` / `os.path.join`.
- UI strings: add both `tr` and `en` keys in `adminfinder/i18n.py`.

### Docs / GitHub

README, CONTRIBUTING, SECURITY, issue templates, and About/topics text. Keep keywords accurate; do not claim features the code does not have.

---

## 4. Issues

Use a template:

- **Bug** — crash, wrong OS behaviour, bad detection
- **Feature** — scanner / TUI / reports
- **Wordlist** — new unique paths or a new product file

Do **not** paste cookies, passwords, session tokens, or private customer domains. Redact targets (`example.com` is enough).

Security issues **in this repository** (not “I found wp-admin on a random site”): see [SECURITY.md](SECURITY.md).

---

## 5. Pull requests

1. Fork the repo. Branch from `main` (`feature/...` or `fix/...`).
2. Keep the diff focused: one topic per PR.
3. Fill in `.github/PULL_REQUEST_TEMPLATE.md`.
4. Describe **why**, not only what you edited.
5. Do not rewrite git history, force-push `main`, or change contributor names.

Maintainers may ask for a smaller split if a PR mixes wordlists, engine changes, and docs.

---

## 6. Review checklist (author)

- [ ] GET/HEAD only; no new attack surface
- [ ] Wordlist paths are unique vs generic + other family files
- [ ] Works in spirit on Windows and Unix (no `cls`-only, no `python` hardcoded if `python3` is required)
- [ ] New UI text exists in both languages
- [ ] No `results/`, secrets, or `user_settings.json` in the commit

Questions: open a Discussion-style issue or comment on an existing ticket.  
https://github.com/rootbytex/admin-panel-finder/issues
