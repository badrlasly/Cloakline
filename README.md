<p align="left">
  <img src="./src/assets/images/cloakline_logo_icon_1797188811999.jpg" alt="Cloakline Logo" width="72" />
</p>

# Cloakline

**Scrub secrets & PII locally before pasting logs, `.env` files, JSON payloads, or CSVs into AI tools—and deterministically restore real values locally with AES-256-GCM encrypted mapping vaults.**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Zero Core Dependencies](https://img.shields.io/badge/Core%20Dependencies-0-16a34a.svg)](./src/core/cloakline.ts)
[![100% Local](https://img.shields.io/badge/Execution-100%25%20Local-0f172a.svg)](./SECURITY.md)
[![TypeScript](https://img.shields.io/badge/TypeScript-Strict-3178c6.svg)](./tsconfig.json)

![Cloakline Redaction Workbench](./docs/screenshots/workbench.png)

---

## The Problem Cloakline Solves

Every day, developers, support teams, and small businesses paste stack traces, `.env` configs, customer CSV exports, or billing JSON payloads into AI assistants, bug trackers, and Slack—accidentally leaking API keys, database credentials, credit cards, IBANs, and customer PII.

Standard redaction (`[REDACTED]`) destroys context so you can't tell if two emails or keys are the same, while enterprise PII engines require heavy Python/Docker servers.

**Cloakline fixes both in one zero-dependency TypeScript core (`src/core/cloakline.ts` + `src/core/crypto.ts`):**

```text
1. RAW INPUT (Never leaves your machine)
   dsn="postgresql://admin:demo-pass-only@db.internal:5432/ledger"
   customer="elena@northwind.eu"  cc="elena@northwind.eu"
   OPENAI_API_KEY=sk-proj-YOUR_KEY_HERE_EXAMPLE

2. SCRUBBED OUTPUT (Safe to paste into any AI tool or support ticket)
   dsn="<DB_URI_1>"
   customer="<EMAIL_1>"  cc="<EMAIL_1>"
   OPENAI_API_KEY=<OPENAI_KEY_1>

3. LOCAL RESTORE (Paste the AI's fix back into Cloakline -> real values restored locally)
   Append ?pool_timeout=15 to postgresql://admin:demo-pass-only@db.internal:5432/ledger
   and notify elena@northwind.eu.
```

---

## Security Architecture (v0.2.0)

- **Mapping Vaults Encrypted at Rest (AES-256-GCM):** A placeholder token plus a plaintext mapping file is a re-identification key. Cloakline keeps vaults in memory only during a session and disables plaintext vault exports. Saving a vault to disk (`--vault-out` or Workbench export) always encrypts it with **AES-256-GCM + PBKDF2-SHA256 (310,000 iterations)** into a `.cloakvault` file (`0600` permissions on CLI) excluded from Git by default via `.gitignore`.
- **Collision-Free Tokenization:** Pre-existing `<TOKEN_N>` literals in untrusted input are scanned and skipped so token substitution attacks cannot coerce `restoreText()` into injecting secrets into attacker-controlled text.
- **Ephemeral Salted SHA-256 Evidence Records:** Audit records document active rules applied and per-report randomly salted SHA-256 fingerprints (the 256-bit random salt is discarded immediately after generation to prevent brute-force reversal or cross-report correlation). Records include an explicit scope notice: sanitization evidence documents data handling, not formal regulatory certification or authorization to share.
- **Strict Zero-Network Browser Execution:** No external font CDNs, analytics, or remote API calls. Every page load makes zero outbound network requests.
- **CSV Formula Injection Protection (CWE-1236):** `scrubCsv` automatically neutralizes spreadsheet formulas (`=`, `+`, `-`, `@`) on export while preserving valid negative numbers (`-42.50`).

---

## Why Cloakline?

| Capability | Cloakline | Microsoft Presidio | Gitleaks / TruffleHog |
| :--- | :--- | :--- | :--- |
| **Runtime Footprint** | Zero-dependency TypeScript (Browser / Node / Edge) | Python + spaCy NLP models + Docker | Go binary focused on Git history |
| **Reversible Round-Trip Restore** | Yes — collision-free `<TOKEN_N>` + AES-256-GCM `.cloakvault` | Irreversible by default | Detection only |
| **Live Logs, AI Prompts & CSVs** | Yes — Workbench, CLI pipe (`scrub` / `restore`), CSV scrubber | Requires custom API wrapper | Primarily Git commits & repos |
| **Math Checksums (Low False Positives)** | Luhn Cards + ISO 13616 Mod-97 IBAN + Shannon Entropy | Regex + NER models | Entropy + provider regex |
| **Zero-Leak Audit Evidence** | Salted SHA-256 Markdown & JSON sanitization records | No | SARIF / JSON findings |

---

## Feature Tour

### 1. Reversible Redaction, Encrypted Vaults & Local Restore
Paste any raw stack trace, `.env`, JSON, or support ticket—or import a local file. Switch seamlessly between **Reversible Tokens** (`<EMAIL_1>`), **Partial Mask** (`e***a@northwind.eu`), and **Full Block** (`[REDACTED_EMAIL]`). Export your session vault encrypted with AES-256-GCM (`.cloakvault`) or unlock an existing `.cloakvault` in **2. Restore Output** to re-hydrate AI replies locally.

### 2. Structured CSV File Scrubber (with CWE-1236 Protection)
Upload any customer, CRM, or billing CSV export. Cloakline profiles every column for risk, scrubs sensitive cells while preserving cross-row token consistency (so analytics joins keep working), neutralizes spreadsheet formula injection (`=HYPERLINK(...)`), and exports a clean `.scrubbed.csv`.

![Cloakline CSV File Scrubber](./docs/screenshots/csv-scrubber.png)

### 3. Custom Rules & Detection Policy Studio (Import / Export Parity)
Toggle built-in detectors, calibrate the **Shannon entropy threshold** for generic `.env` & camelCase JSON secrets, configure exact-match allowlists, and create organization-specific regex rules (e.g., `INV-[0-9]{6}`). Import or export `cloakline.config.json` directly for 1:1 parity with the CLI.

![Cloakline Rules & Policy Studio](./docs/screenshots/policy-studio.png)

### 4. Zero-Leak Sanitization Evidence Records
Generate **Markdown** or **JSON** (`cloakline.audit.v2`) sanitization records mapped for reference to **GDPR Art. 32**, **SOC 2 CC6.1**, **PCI-DSS Req. 3.4**, and **HIPAA Safe Harbor**. Records list every active rule applied plus ephemeral salted SHA-256 fingerprints—guaranteed to contain zero raw secrets or vault mappings.

![Cloakline Compliance Audit](./docs/screenshots/compliance-audit.png)

---

## Three Ways to Use Cloakline

### Option A — Local Web Workbench
Run the interactive privacy workbench locally in under 10 seconds:

```bash
git clone https://github.com/badrlasly/Cloakline.git
cd Cloakline
npm install
npm run dev
```
Open `http://localhost:3000`. All processing stays strictly in browser memory with zero network calls.

### Option B — Local CLI (Scrub, Encrypted Vault & Restore)
Pipe logs, `.env` files, or CSV spreadsheets directly through the CLI:

```bash
# 1. Scrub logs and save an AES-256-GCM encrypted vault (mode 0600, excluded from Git)
cat prod.log | CLOAKLINE_PASSPHRASE="your-strong-passphrase" \
  npm run cli -- scrub --config=cloakline.config.json --vault-out=session.cloakvault > prod.safe.log

# 2. Restore tokens from an AI reply locally using the encrypted vault
cat ai-reply.txt | CLOAKLINE_PASSPHRASE="your-strong-passphrase" \
  npm run cli -- restore --vault-in=session.cloakvault > ai-reply.restored.txt

# 3. Partial masking mode (no vault needed)
cat server.log | npm run cli -- scrub --mode=mask

# 4. Scrub a CSV spreadsheet with cross-row tokens & CWE-1236 formula protection
cat customers.csv | npm run cli -- scrub-csv > customers.scrubbed.csv
```

### Option C — Zero-Dependency TypeScript / JavaScript SDK
Import the pure TypeScript engine (`src/core/cloakline.ts` + `src/core/crypto.ts` via `src/index.ts`) directly into any Node.js 20+, Browser, Deno, or Edge app:

```ts
import {
  redactText,
  restoreText,
  scrubCsv,
  encryptVault,
  decryptVault,
  buildSaltedAuditReport,
} from './src/index';

// 1. Scrub sensitive text locally before sending to an external API or LLM
const scrubbed = redactText(rawStackTrace, {
  mode: 'token', // 'token' | 'mask' | 'block'
  entropyThreshold: 3.6,
});

// 2. Encrypt the vault at rest with AES-256-GCM if storing between sessions
const encryptedVault = await encryptVault(scrubbed.vault, 'your-strong-passphrase');

// 3. Decrypt locally and deterministically restore original values in the response
const vault = await decryptVault(encryptedVault, 'your-strong-passphrase');
const restored = restoreText(externalReplyWithTokens, vault);

// 4. Generate a zero-leak salted SHA-256 sanitization evidence record
const audit = await buildSaltedAuditReport(scrubbed, {
  sourceLabel: 'Incident #4821',
  timestampIso: new Date().toISOString(),
});

// 5. Scrub CSV data preserving cross-row tokens and neutralizing formulas
const cleanTable = scrubCsv(rawCsvString, { mode: 'token' });
```

---

## Built-In Detectors (17 High-Signal Rules)

| Category | Detector | Token | Verification / Guard | Frameworks |
| :--- | :--- | :--- | :--- | :--- |
| **Secrets** | PEM Private Key Block | `<PRIVATE_KEY_N>` | RSA (up to 8192-bit), EC, OpenSSH, PKCS8 | SOC 2, GDPR |
| **Secrets** | Database Connection URI | `<DB_URI_N>` | Postgres, MongoDB, MySQL, Redis, AMQP | SOC 2, PCI-DSS |
| **Secrets** | Anthropic API Key | `<ANTHROPIC_KEY_N>` | `sk-ant-...` dedicated detector | SOC 2 |
| **Secrets** | OpenAI API Key | `<OPENAI_KEY_N>` | `sk-proj-`, `sk-svcacct-`, `sk-` | SOC 2 |
| **Secrets** | AWS Access Key ID | `<AWS_KEY_N>` | `AKIA`, `ASIA`, `ABIA`, `ACCA` | SOC 2, PCI-DSS |
| **Secrets** | GitHub Access Token | `<GITHUB_TOKEN_N>` | `ghp_`, `gho_`, `ghs_`, `github_pat_` | SOC 2 |
| **Secrets** | Stripe API Key | `<STRIPE_KEY_N>` | `sk_live_`, `rk_live_`, `sk_test_` | SOC 2, PCI-DSS |
| **Secrets** | Slack Bot / User Token | `<SLACK_TOKEN_N>` | `xoxb-`, `xoxp-`, `xoxa-` | SOC 2 |
| **Secrets** | Google Cloud API Key | `<GCP_KEY_N>` | `AIza...` | SOC 2 |
| **Secrets** | JSON Web Token (JWT) | `<JWT_N>` | Signed 3-segment `eyJ...` structure | SOC 2, GDPR |
| **Secrets** | High-Entropy Secret Assignment | `<SECRET_N>` | `.env` & camelCase JSON + **Shannon Entropy** (`>= 3.6 bits/char`) | SOC 2 |
| **Financial** | Payment Card Number | `<CARD_N>` | **Luhn Checksum** (rejects random IDs) | PCI-DSS, GDPR |
| **Financial** | IBAN Bank Account | `<IBAN_N>` | **ISO 13616 Mod-97 Checksum** | PCI-DSS, GDPR |
| **Identity** | US Social Security Number | `<SSN_N>` | Area/group/serial validity guards | HIPAA, GDPR, SOC 2 |
| **Identity** | Email Address | `<EMAIL_N>` | RFC-aligned email matcher | GDPR, HIPAA |
| **Identity** | Phone Number | `<PHONE_N>` | International `+E.164` & NA formats | GDPR, HIPAA |
| **Network** | IPv4 Address | `<IP_N>` | Valid 0–255 octets (ignores loopback) | GDPR, SOC 2 |

---

## Project Structure

```text
.
├── src/
│   ├── core/
│   │   ├── cloakline.ts         # Zero-dependency redaction, restore, CSV & audit engine
│   │   ├── crypto.ts            # Web Crypto AES-256-GCM vault encryption & salted SHA-256
│   │   ├── cloakline.test.ts    # Automated node:test unit & security regression suite
│   │   └── samples.ts           # Deterministic demo payloads & CSV dataset
│   ├── components/
│   │   ├── WorkbenchView.tsx    # Live Scrub, Encrypted Vault Export/Unlock & Restore UI
│   │   ├── CsvScrubberView.tsx  # Column exposure profiler & CSV sanitizer
│   │   ├── PolicyStudioView.tsx # Built-in toggles, entropy slider, Import/Export policy JSON
│   │   ├── AuditReportView.tsx  # Ephemeral salted SHA-256 evidence record generator
│   │   └── CodexOssKitView.tsx  # Open-source launch checklist & maintainer kit
│   ├── cli.ts                   # Stdin/stdout CLI (`scrub`, `restore`, `scrub-csv`)
│   ├── index.ts                 # Library barrel export
│   └── App.tsx                  # Main workspace shell
├── docs/
│   ├── screenshots/             # Real product screenshots rendered in README
│   └── ci-workflow.yml          # Ready-to-enable GitHub Actions CI workflow
├── .github/
│   ├── ISSUE_TEMPLATE/          # Bug report & new detector rule templates
│   └── pull_request_template.md # Security & test verification PR checklist
├── SECURITY.md                  # Zero-network guarantee, vault threat model & disclosure
├── CONTRIBUTING.md              # Guide for adding new detector rules safely
└── LICENSE                      # MIT License
```

---

## Testing & Verification

```bash
# Run core engine & security regression tests
npm test

# TypeScript strict type-check
npm run lint

# Production build
npm run build
```

## Security & Privacy Guarantee

Cloakline's core engine (`src/core/cloakline.ts`, `src/core/crypto.ts`) has **zero runtime dependencies** and makes **zero network calls**. See [SECURITY.md](./SECURITY.md) for the vault threat model and responsible disclosure guidelines.

## Contributing

Contributions for regional PII detectors (EU VAT, UK NINO, National IDs), ReDoS fuzz tests, MCP / IDE integrations, and framework adapters are welcome! Read [CONTRIBUTING.md](./CONTRIBUTING.md) to get started.

## License

MIT — Copyright (c) 2026 Cloakline Contributors. See [LICENSE](./LICENSE).
