# Next Transit ERP

An ERP platform for managing internal company activities.

The Python backend serves the original NextTransit ERP HTML interface and
persists its existing modules in SQLite locally or PostgreSQL when `DATABASE_URL`
is configured. Catalogue and Engineering use the
profile access matrix, and their changes are checked by the backend as well as
the interface.

## Run locally

From `C:\Projects\nexttransit-erp`, run:

```powershell
cd C:\Projects\nexttransit-erp
$env:NEXTTRANSIT_LOCAL_TESTING = "1"
python app.py
```

Open <http://127.0.0.1:5000>. On first run, create the administrator account.
Later visits require an email and password. The server binds to localhost by
default; do not expose it directly to the internet. This app does not provide
a cloud spending cap, CDN/WAF, or DDoS protection; choose and configure those
at the hosting provider before any hosted deployment.

The local database is `instance\nexttransit.sqlite3`. Set `NEXTTRANSIT_DATABASE`
to use a different path. The app creates its tables without deleting existing
database tables. For local development without an internet connection or
machine license, set `NEXTTRANSIT_LOCAL_TESTING=1` before running `python app.py`.
This switch is intended only for your own local test instance.

## Desktop app

To open the ERP in its own application window instead of a separate browser,
install the desktop dependencies and start the launcher:

```powershell
python -m pip install -r requirements-desktop.txt
python nexttransit_desktop.py
```

On Windows, the desktop window uses the Microsoft Edge WebView2 runtime. If it
is missing, install the WebView2 Runtime and launch again. The ERP backend
listens only on localhost and stops when the desktop window closes.

For offline testing on your own PC, run the desktop launcher with
`--local-test`. This skips the internet and machine-license checks for that
local instance only:

```powershell
python nexttransit_desktop.py --local-test
# Or, with the packaged executable:
.\dist\NextTransit-Updated.exe --local-test
```

The equivalent environment switch is `$env:NEXTTRANSIT_LOCAL_TESTING = "1"`.
Without this explicit switch, desktop and standalone launches continue to
require the configured license service and a valid machine license. Do not use
local-test mode for customer deployments.

To use the desktop window as a client of the hosted SaaS instead, configure the
HTTPS service origin before launching:

```powershell
$env:NEXTTRANSIT_SAAS_URL = "https://your-erp-service.run.app"
python nexttransit_desktop.py
# Or use the packaged executable:
.\dist\NextTransit-Updated.exe
```

The packaged executable also accepts
`--saas-url https://your-erp-service.run.app`. This opens the hosted service
directly and does not start a local ERP server or create a local ERP database.
Hosted customer access continues to require the configured HTTPS service
origin; `--local-test` is only for a local standalone test instance.

To build a Windows executable, run this from the project directory:

```powershell
python -m PyInstaller --noconfirm --clean --onefile --windowed --name NextTransitERP --icon "$((Resolve-Path .\assets\nexttransit.ico).Path)" --add-data "$((Resolve-Path .\static).Path);static" --collect-all webview --collect-all pythonnet --collect-all clr_loader --specpath build --workpath build\work --distpath dist desktop.py
```

The executable uses the cropped NT/flame mark from `assets\nexttransit-logo.png`
as its Windows icon and is created at `dist\NextTransitERP.exe`. Its database is stored
in `%LOCALAPPDATA%\NextTransitERP\nexttransit.sqlite3` so it persists between
launches and does not need write access to the application folder.

## Online license payments

The vendor license service can create a Chargily Pay checkout and activate a
machine-bound license after receiving a valid, signed `checkout.paid` webhook.
The vendor service must be reachable over HTTPS for Chargily webhooks. Configure
these values as environment variables (use Google Secret Manager for secrets):

- `CHARGILY_API_KEY`: Chargily test or live API key.
- `CHARGILY_API_URL`: the matching HTTPS checkout endpoint, such as
  `https://pay.chargily.net/test/api/v2/checkouts` for test mode.
- `CHARGILY_WEBHOOK_SECRET`: webhook HMAC secret; if omitted, the API key is used.
- `LICENSE_SERVER_PUBLIC_URL`: public HTTPS base URL for the vendor service.
- `NEXTTRANSIT_PUBLIC_URL`: public HTTPS base URL for the ERP.
- `LICENSE_SERVER_REQUIRE_CHARGILY=1`: refuse startup if Chargily is not configured.
- `NEXTTRANSIT_LICENSE_SERVER_URL`: license-service URL used by the ERP; it must
  be HTTPS outside local development.

Test and live mode use separate Chargily API keys and URLs. Do not put either
the Chargily API key or the vendor signing private key in the ERP executable.
Standalone desktop activations remain machine-bound. SaaS orders include the
organization ID in the signed license; the ERP checks that binding before
granting access and applies plan modules per organization.

## Hosted SaaS (Google Cloud Run)

Dockerfiles are provided for the ERP and the separate vendor license service.
Both services support PostgreSQL, so Cloud Run instances do not depend on
ephemeral local files. The ERP image requires `NEXTTRANSIT_SAAS_MODE=1` (already
set in its Dockerfile), `DATABASE_URL`, and
`NEXTTRANSIT_LICENSE_SERVER_URL`. The vendor image requires
`LICENSE_SERVER_DATABASE_URL`, `LICENSE_SERVER_ADMIN_PASSWORD`,
`LICENSE_SERVER_PRIVATE_KEY`, Chargily configuration, and the HTTPS public URLs
described above. Keep the signing private key and payment credentials in Google
Secret Manager; mount the key file into the vendor container and never include
it in either image.

Attach Cloud SQL to both Cloud Run services and use distinct PostgreSQL
databases (or otherwise isolated schemas/roles). For Cloud SQL Unix sockets,
the connection URL can use a `host=/cloudsql/PROJECT:REGION:INSTANCE` query
parameter; URL-encode credentials and the socket path as required by libpq.
Configure Cloud Run's Cloud SQL attachment and service accounts with least
privilege. The vendor service must be publicly reachable by Chargily's webhook,
but protect `/admin` with its strong password and HTTPS.

Build each image from its own project directory and deploy the ERP and vendor
service as separate Cloud Run services. Set `NEXTTRANSIT_LICENSE_SERVER_URL`
to the vendor service's HTTPS URL, then set `LICENSE_SERVER_PUBLIC_URL` and
`NEXTTRANSIT_PUBLIC_URL` to the final service URLs and configure the matching
Chargily webhook. Use Chargily test credentials first; switch to live
credentials only after successful end-to-end payment and tenant-isolation
checks. A custom domain is optional; Cloud Run provides HTTPS service URLs.

This repository contains deployment images and storage support, but no cloud
resources have been created and the app is not yet a live service. Deployment
still requires a Google Cloud project, Cloud SQL instance/databases, Secret
Manager values, Chargily credentials, and successful PostgreSQL integration
tests. Do not send real customer or financial data until those steps and
production security/privacy reviews are complete.

## Users and permissions

Administrators can create and manage users from **Settings → Users and access**.
Each account has a name, unique email, password, and profile with module and
action rights. Passwords must be at least 12 characters and are stored as
scrypt hashes. Users need an active profile to access ERP data. Catalogue
editors can change catalogue fields; Engineering access can be granted without
administrator access. Other sensitive modules remain administrator-only.

Sessions expire after eight hours of inactivity. Sign out ends the current
session. Data APIs require a valid session and CSRF token, and enforce profile
permissions on the server.

## Accounting, taxes, and product compliance

Accounting has an Odoo-inspired workspace for the existing customer invoices,
supplier bills, customer receipts, supplier payment orders, bank reconciliation,
journals, general ledger, trial balance, management statements, manual entries,
and SCF chart of accounts. These screens reuse existing ERP records rather than
creating duplicate accounting data. Supplier bills currently use the expense
workflow (one category per bill); multi-line vendor bills and the rest of
Odoo's broader feature set are not implemented in this phase.

The built-in Algerian SCF accounts are a starter subset: administrators can add
or edit accounts and change expense mappings in **Accounting → Chart of
accounts**. Mapping changes apply to new postings; they do not rewrite existing
journal entries. These reports remain management accounts and are not a
substitute for accountant-prepared statutory statements.

The tax calendar includes the 2026 Finance Law updates already represented in
the application. Training and apprenticeship allocation estimates are separate
1% targets on semiannual gross payroll by default. Record eligible expenditure
for each purpose in the declaration; the displayed shortfall is an estimate,
not a filed return or an official amount due. Confirm rates, eligibility, and
filing requirements with an Algerian accountant before relying on them.

**Compliance → Food-supplement product reviews** tracks classification,
composition, labelling, health-claim, approval-reference, and distribution
evidence for decree F2026085. “Review checklist complete” is only an internal
workflow state; it does not certify that a product may be marketed.

## Test data and erasure

The app is configured for local testing and does not require privacy notice
environment variables to create accounts or save data. Use fictional sample
data only; this setting does not establish that the app is ready for real
personal data or production use.

Deleting a user profile disables the login, pseudonymizes the account name and
email, and removes uploads attached to that profile. The linked employee,
payroll, attendance, and other ERP records are retained unchanged pending an
approved field-level retention schedule; this is not a complete erasure of
those records. Deleting a regular record removes its attached uploads and file
references.

Document uploads are stored in SQLite, limited to 20 MB per file and 250 MB
total.

## Tests

```powershell
python -m unittest -v
```
