# Yii-Toolkit

Modular Yii security assessment toolkit for authorized testing.

## What's improved
- Split into reusable modules under `yii_toolkit/`:
  - `http_client.py` (HTTP session and requests)
  - `output.py` (banner + colored logging)
  - `fingerprint.py` (Yii detection)
  - `recon.py` (route/file/admin/CMS discovery)
  - `reporting.py` (summary + JSON output)
- Main runner remains `main.py` and orchestrates fingerprint/recon/vuln/bruteforce/injection modules.
- Added CMS-aware checks for Yii ecosystem deployments, including:
  - Craft CMS (Yii2)
  - HumHub (Yii2)
  - EasyiiCMS (Yii2)

## CMS things that affect Yii deployments
Yii-based CMS distributions frequently introduce additional public endpoints and config paths that can impact security posture:
- Admin panel routes (`/admin`, `/index.php?p=admin/login`, `backend` routes)
- Installer/bootstrap endpoints left enabled
- Project/runtime logs and dynamic config files exposed
- CMS-specific auth/login routes with weak hardening

These are now included in recon and vulnerability checks.

## Usage
```bash
python3 main.py -t https://target.tld all
python3 main.py -t https://target.tld fp recon
python3 main.py -t https://target.tld vulns
```

> Use only on systems you are explicitly authorized to test.
