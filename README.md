# Phishing Email Analyzer

[![CI](https://github.com/Skull4721/phishing-email-analyzer/actions/workflows/ci.yml/badge.svg)](https://github.com/Skull4721/phishing-email-analyzer/actions/workflows/ci.yml)

When an employee clicks **Report phishing**, someone on the help desk or security team has to decide quickly whether the email is dangerous. This tool reads the raw email (`.eml`) and gives:

- a verdict: **Malicious**, **Suspicious** or **Likely safe**, with a 0-100 score
- every reason, written in plain English, with the evidence (all URLs and domains de-fanged)
- a MITRE ATT&CK mapping
- recommended response steps (block the sender, purge from mailboxes, reset the password if the user clicked, and so on)

It runs fully offline. It never fetches a link, never opens or renders an attachment, and never stores what you upload.

| Phishing verdict | Safe verdict |
|---|---|
| ![Malicious verdict](docs/verdict-malicious.png) | ![Likely safe verdict](docs/verdict-safe.png) |

![Home page with upload form and samples](docs/home.png)

## Features

**Header analysis**
- From vs Reply-To vs Return-Path domain mismatch (the Return-Path check adds no points when DMARC passes, since mailing services legitimately use their own bounce domain)
- Display-name impersonation: an internal role ("IT Support", "Payroll", "CEO") or a configured staff name on an outside address, or a display name that contains a different email address
- `Authentication-Results` parsing for SPF, DKIM and DMARC, including missing results. Only headers stamped by your own gateway (`trusted_authserv_ids`) are trusted, because a sender can write any `Authentication-Results` header they like. Falls back to `Received-SPF`.
- `Received` chain: hop count, private (RFC 1918) and impossible (loopback, link-local) addresses, timestamps going backwards, slow delivery, a `Date` in the future

**Lookalike domains** against a configured list of protected domains, checked on the sender, Reply-To, Return-Path and every link: punycode (`xn--`), homoglyphs and confusables (Cyrillic/Greek letters, `1`/`l`, `0`/`o`, `rn`/`m`), small edit distance (Damerau-Levenshtein), added or removed hyphens, extra words, TLD swaps, and the protected name used as a subdomain of another domain.

**Links**, from both HTML and text parts (quoted-printable and base64 decoded): link text that shows one site but opens another, bare IP URLs (including decimal and hex forms), URL shorteners, `user@host` tricks, abused TLDs, domains not seen before, `javascript:`/`data:` links and HTML forms that post data.

**Attachments**, by name, declared type and file signature only: double extensions, right-to-left override characters, risky types (`.exe`, `.js`, `.iso`, `.img`, `.html`, macro-enabled `.docm`/`.xlsm`, ...), content that does not match the extension (a "PDF" that starts with `MZ`), MIME type vs extension mismatch, encrypted archives or a password mentioned in the body, and scripts inside ZIPs (names read from the index; nothing is extracted). SHA-256 is reported for every attachment.

**Content**: urgency and pressure phrases, credential requests, business email compromise patterns (gift cards, bank detail changes, "are you at your desk", secrecy), and brand names in the sender name or subject that do not match the sending domain.

**Report-button wrappers**: if the file is a forward with exactly one attached email (what most "Report phishing" buttons send), the attached original is analyzed. `--no-unwrap` turns this off.

## Scoring

Each finding carries a weight. The score is the sum, clamped to 0-100. A full SPF/DKIM/DMARC pass is a small trust signal (-10).

| Score | Verdict |
|---|---|
| 60-100 | Malicious |
| 25-59 | Suspicious |
| 0-24 | Likely safe |

Thresholds are configurable. Weights live next to each detector so the reason for every point is in one place.

MITRE ATT&CK techniques are listed only for Suspicious or Malicious verdicts:

| Technique | Used when |
|---|---|
| T1566.001 Spearphishing Attachment | risky attachment findings |
| T1566.002 Spearphishing Link | link findings, credential requests, lookalike link domains |
| T1566.003 Spearphishing via Service | sent from or linking to a configured third-party service (file sharing, chat) |
| T1656 Impersonation | display-name, staff, brand and BEC impersonation |
| T1036.002 / .007 / .008 | right-to-left override, double extension, file type disguise |
| T1027.013 | encrypted archive |

## Architecture

```mermaid
flowchart LR
    A[.eml upload / paste / CLI file] --> B[Size limit]
    B --> C[parser.py<br/>bounded MIME walk, charset fallback,<br/>hash + sniff attachments]
    C --> D[ParsedEmail]
    D --> E1[headers]
    D --> E2[lookalike]
    D --> E3[links]
    D --> E4[attachments]
    D --> E5[content]
    E1 & E2 & E3 & E4 & E5 --> F[Findings<br/>weight + explanation + evidence]
    F --> G[scoring.py<br/>verdict, MITRE mapping, actions]
    G --> H1[CLI text / JSON]
    G --> H2[FastAPI + Jinja web UI]
    G --> H3[POST /api/analyze JSON]
    CFG[config.py / pea.toml] -.-> E1 & E2 & E3 & E5 & G
```

```
src/pea/
  parser.py        raw bytes -> ParsedEmail (the only place that touches MIME)
  detectors/       pure functions: (ParsedEmail, Config) -> list[Finding]
    headers.py  lookalike.py  links.py  attachments.py  content.py
  scoring.py       verdict thresholds, ATT&CK mapping, response steps
  analyzer.py      wires parser -> detectors -> scoring
  domains.py       URL/host helpers and de-fanging
  config.py        demo defaults + TOML loading
  evaluate.py      accuracy on a labelled folder
  cli.py           `pea analyze`, `pea evaluate`
  web/             FastAPI app, templates, CSS (no JavaScript)
samples/           18 synthetic .eml files + manifest.json (labels)
scripts/make_samples.py   regenerates the samples
```

## Run it locally

Needs Python 3.11 or newer.

**Windows (PowerShell)**
```powershell
git clone https://github.com/Skull4721/phishing-email-analyzer.git
cd phishing-email-analyzer
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
pea analyze samples\09-credential-harvest.eml
python -m pea.web          # then open http://127.0.0.1:8000
```

**macOS / Linux**
```bash
git clone https://github.com/Skull4721/phishing-email-analyzer.git
cd phishing-email-analyzer
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
pea analyze samples/09-credential-harvest.eml
python -m pea.web          # then open http://127.0.0.1:8000
```

The home page lists every sample, so a reviewer can click through a phishing and a safe verdict in under a minute. The web app binds to `127.0.0.1` by default; set `PEA_HOST` / `PEA_PORT` to change that (see `.env.example`). There are no accounts or passwords.

### CLI

```bash
pea analyze message.eml            # readable report
pea analyze message.eml --json     # for scripts, SOAR or ticket systems
pea analyze message.eml --config pea.toml
pea evaluate samples               # accuracy against manifest.json labels
```

### JSON API

```bash
curl -s --data-binary @samples/10-bec-gift-card.eml http://127.0.0.1:8000/api/analyze
```

### Configure for your organisation

The built-in defaults describe the fictional demo company Bluepeak Freight. Copy `pea.example.toml` to `pea.toml`, set your internal domains, protected domains (yours, key vendors, your bank), staff names, known domains and the hostname of your mail gateway, then pass `--config pea.toml` or set `PEA_CONFIG`.

## Testing

```bash
ruff check . && ruff format --check .
pytest --cov
```

169 tests, 96% branch coverage (measured locally on Python 3.13). They cover every detector, the threshold boundaries, MIME edge cases (nested multipart, nesting deeper than the limit, malformed headers, raw 8-bit headers, windows-1252 and unknown charsets, quoted-printable and base64 bodies, corrupt ZIPs), the CLI, config validation, and the web app: upload limits by `Content-Length` and by streamed chunked body, path traversal on the sample route, the security headers, and XSS payloads in the Subject, display name, link text and attachment name all rendering escaped.

## Accuracy on the sample set

Measured with `pea evaluate samples` on the 18 included emails:

| | Result |
|---|---|
| Exact verdict match | 17 / 18 (94.4%) |
| Threat detection (Malicious or Suspicious vs Likely safe) | precision 100%, recall 100% |
| False positives on the 7 benign emails | 0 |

The one miss: `14-iso-attachment.eml` (a purchase-order lure with an `.iso` disk image) was labelled Malicious but scored 50, Suspicious. The disk image (+40) and missing authentication (+10) are the only signals; the text is bland. That is still escalated for review, and I left the weights alone rather than tune them to this one file.

**Be honest about what this means:** these emails are synthetic and were written by the same person who wrote the detectors, so they test that each detector works as intended, not how the tool performs on real-world mail. Real phishing is more varied, and real legitimate mail is messier (marketing mail with shorteners, vendors with odd routing). Expect more false positives and misses on real traffic until the config and weights are tuned on your own reported-mail history.

All sample companies, people and domains are fictional (`.test`, `.example`). Attachment "malware" is harmless placeholder bytes that only start with a file signature such as `MZ`; none of it can run.

## Tech stack

| Area | Tools |
|---|---|
| Language | Python 3.11+ (standard-library email parsing) |
| Web | FastAPI, Uvicorn, Jinja2 |
| Detection | Header, link, look-alike domain, content and attachment detectors |
| Mapping | MITRE ATT&CK techniques |
| Quality | pytest + coverage, Ruff |
| CI | GitHub Actions |

## Project layout

```text
src/pea/                 Email parser, detectors, scoring, CLI and web app
src/pea/detectors/       One module per detection area
samples/                 Safe and phishing .eml examples
scripts/make_samples.py  Builds the sample emails
docs/                    Screenshots
tests/                   pytest suite
```

## What CI checks

Every push and pull request runs [GitHub Actions](.github/workflows/ci.yml):

- **Test**: Lint; Test; Accuracy on the synthetic sample set

## Design decisions and trade-offs

- **Pure detectors.** Each detector is a function from a parsed email to findings. That makes them easy to unit test, easy to add, and easy to explain: a finding is the unit of explanation, not an opaque model score.
- **Additive weights instead of machine learning.** A help desk analyst can read exactly why something scored 75 and argue with any single point. The trade-off is that weights are hand-set and need tuning on real data.
- **Hostile-input handling.** Body size is capped by an outer ASGI middleware before parsing (both declared length and streamed bytes). The MIME walk is iterative with depth and part limits. Bad charsets fall back to UTF-8 with replacement. Attachments are hashed and signature-checked only; ZIPs are listed, not extracted.
- **No rendering, no fetching.** The email's HTML is parsed with the standard library parser to extract text and links; it is never displayed. Jinja autoescaping is on, nothing is marked safe, and a strict Content-Security-Policy (`default-src 'none'`) blocks scripts, frames and remote images even if something slipped through. The UI uses no JavaScript.
- **Trusting only your own gateway's authentication results.** Attackers can add fake `Authentication-Results: ... dmarc=pass` headers. The tool uses only headers stamped by the hosts in `trusted_authserv_ids`.
- **Offline.** No WHOIS, DNS, URL reputation or sandbox. That keeps it safe to run on a help desk laptop and makes results reproducible, at the cost of signals like domain age.
- **No Public Suffix List dependency.** Registrable domains use a small built-in list of multi-label suffixes (`co.uk`, `com.au`, ...). Good enough for lookalike checks; a full PSL would be more accurate.

## Limitations

- Phrase lists are English only.
- "Newly seen domain" means "not in your configured known-domains list", not real domain age.
- The confusables table covers common phishing characters, not the full Unicode confusables data.
- Archives other than ZIP (RAR, 7z) are flagged by type but their contents are not listed. Office documents are not inspected for macros beyond the file extension.
- The sample set is small and synthetic (see above).
- There is no login on the web UI. It is meant to run locally or behind your own SSO/reverse proxy.

## Ideas for later

- Optional enrichment plugins (domain age via WHOIS, URL reputation, VirusTotal hash lookup) behind an explicit opt-in flag
- Read reported mail directly from a shared mailbox (Microsoft Graph / IMAP) and post the verdict to the ticket
- Full Public Suffix List and Unicode confusables data
- OLE/VBA macro detection inside Office files with `oletools`
- Weight tuning from a labelled history of real reports, with a per-detector precision report
- Export STIX indicators (sender, domains, hashes) for sharing with a threat intel platform

## License

MIT
