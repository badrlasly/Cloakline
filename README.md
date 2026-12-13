<p align="left">
  <img src="./src/assets/images/cloakline_logo_icon_1797188811999.jpg" alt="Cloakline Logo" width="72" />
</p>

# Cloakline

**Scrub secrets & PII locally before pasting logs, `.env` files, JSON payloads, or CSVs into AI tools—and deterministically restore real values locally using AES-256-GCM encrypted mapping vaults.**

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

## Security Architecture (v0.3.0)

- **Mapping Vaults Encrypted at Rest (AES-256-GCM + AAD):** A placeholder token plus a plaintext mapping file is a re-identification key. Cloakline keeps vaults in memory only during a session and refuses plaintext vault exports. Persisted `.cloakvault` files require a **>= 12-character passphrase** (4+ distinct characters), use **PBKDF2-HMAC-SHA256 (600,000 iterations)** + **AES-256-GCM** with Additional Authenticated Data (AAD) binding envelope metadata (`schema`, `iterations`, `sessionId`), enforce KDF parameter bounds (`100k–2M`) on decryption to prevent downgrade/DoS attacks, write atomically with `0600` POSIX permissions on CLI (including tightening existing files and rejecting symlinks), and are excluded from Git via `.gitignore`.
- **Safe-by-Default External / AI SDK API:** `redactForExternal()` and `toSafeOutput()` strictly separate externally shareable redacted payloads from local-only `LocalSessionVault` objects so integrations cannot accidentally serialize `originalText` or raw secrets to external LLM providers.
- **Collision-Free & Session-Bound Restoration:** Pre-existing `<TOKEN_N>` literals in untrusted input are scanned and skipped to prevent token substitution attacks. Single-pass restoration prevents nested placeholder re-expansion, and `restoreText(..., { expectedSessionId })` / CLI `--expected-session` guards against accidental cross-session restoration.
- **ReDoS & Resource Guards:** Custom regex rules undergo static structural ReDoS rejection (blocking nested quantifiers, quantified alternations, backreferences, excessive repetition/nesting, and > 256-char patterns) plus adversarial canary timing probes, backed by input size caps (`2M` chars default) and per-rule execution budgets.
- **Full 256-Bit Salted SHA-256 Evidence Records:** Audit records (`cloakline.audit.v2`) emit full 64-hex-character SHA-256 fingerprints salted with a per-report 256-bit random salt discarded immediately after generation, list active `rulesApplied`, and include an explicit scope disclaimer clarifying they document sanitization handling—not formal regulatory certification or authorization to share.
- **Strict Zero-Network Browser Execution & CSV Formula Protection:** Zero external font CDNs, analytics, or remote API calls in the web workbench. `scrubCsv` neutralizes spreadsheet formulas (`=`, `+`, `-`, `@`, tab/newline/whitespace-prefixed formulas) while preserving plain numeric negatives (`-42.50`), UTF-8 BOMs, multiline quoted cells, and malformed extra columns.

> **Honest Limitations:** No redaction utility can guarantee 100% detection of arbitrary unstructured secrets or replace endpoint security. Read [SECURITY.md](./SECURITY.md) for the complete threat model, KDF rationale, JS regex timeout limitations, and vault backup guidance.

---

## Why Cloakline?

| Capability | Cloakline | Microsoft Presidio | Gitleaks / TruffleHog |
| :--- | :--- | :--- | :--- |
| **Runtime Footprint** | Zero-dependency TypeScript (Browser / Node / Edge) | Python + spaCy NLP models + Docker | Go binary focused on Git history |
| **Reversible Round-Trip Restore** | Yes — collision-free `<TOKEN_N>` + AES-256-GCM `.cloakvault` | Irreversible by default | Detection only |
| **Safe AI Integration Boundary** | Yes — `redactForExternal()` separates safe payload & local vault | Manual wrapper | Primarily Git commits & repos |
| **Math Checksums (Low False Positives)** | Luhn Cards + ISO 13616 Mod-97 IBAN + Shannon Entropy | Regex + NER models | Entropy + provider regex |
| **Zero-Leak Processing Evidence** | Full 256-bit salted SHA-256 Markdown & JSON records | No | SARIF / JSON findings |

---

## Feature Tour

### 1. Reversible Redaction, Encrypted Vaults & Local Restore
Paste any raw stack trace, `.env`, JSON, or support ticket—or import a local file. Switch seamlessly between **Reversible Tokens** (`<EMAIL_1>`), **Partial Mask** (`e***a@northwind.eu`), and **Full Block** (`[REDACTED_EMAIL]`). Export your session vault encrypted with AES-256-GCM (`.cloakvault`) or unlock an existing `.cloakvault` in **2. Restore Output** with explicit session context visibility.

### 2. Structured CSV File Scrubber (with Formula Injection Protection)
Upload any customer, CRM, or billing CSV export. Cloakline profiles every column for risk, scrubs sensitive cells while preserving cross-row token consistency (so analytics joins keep working), neutralizes spreadsheet formula injection (`=HYPERLINK(...)`), and exports a clean `.scrubbed.csv`.

![Cloakline CSV File Scrubber](./docs/screenshots/csv-scrubber.png)

### 3. Custom Rules & Detection Policy Studio (Import / Export Parity)
Toggle built-in detectors, calibrate the **Shannon entropy threshold** for generic `.env` & camelCase JSON secrets, configure exact-match allowlists, and create organization-specific regex rules (e.g., `INV-[0-9]{6}`) with live ReDoS validation. Import or export `cloakline.config.json` directly for 1:1 parity with the CLI.

![Cloakline Rules & Policy Studio](./docs/screenshots/policy-studio.png)

### 4. Zero-Leak Sanitization Evidence Records
Generate **Markdown** or **JSON** (`cloakline.audit.v2`) sanitization evidence records mapped for reference to **GDPR Art. 32**, **SOC 2 CC6.1**, **PCI-DSS Req. 3.4**, and **HIPAA Safe Harbor**. Records include active rules applied and full 256-bit ephemeral salted SHA-256 fingerprints—guaranteed to exclude raw secrets and vault mappings.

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
Open `http://localhost:3000`. All processing stays strictly in browser memory with zero outbound network requests.

### Option B — Local CLI (Scrub, Atomic Encrypted Vault & Session-Bound Restore)
Pipe logs, `.env` files, or CSV spreadsheets directly through the CLI. Prefer `CLOAKLINE_PASSPHRASE` or `--passphrase-file` (0600) rather than `--passphrase` on the command line:

```bash
# 1. Scrub logs, atomically save an AES-256-GCM vault (mode 0600), and emit a zero-leak audit record
cat prod.log | CLOAKLINE_PASSPHRASE="your-12plus-char-passphrase!" \
  npm run cli -- scrub --config=cloakline.config.json \
  --vault-out=session.cloakvault --audit-out=audit.json > prod.safe.log

# 2. Restore tokens from an AI reply locally (optionally enforcing --expected-session)
cat ai-reply.txt | CLOAKLINE_PASSPHRASE="your-12plus-char-passphrase!" \
  npm run cli -- restore --vault-in=session.cloakvault > ai-reply.restored.txt

# 3. Partial masking mode (no vault needed)
cat server.log | npm run cli -- scrub --mode=mask

# 4. Scrub a CSV spreadsheet with cross-row tokens & formula injection protection
cat customers.csv | npm run cli -- scrub-csv > customers.scrubbed.csv
```

### Option C — Zero-Dependency TypeScript / JavaScript SDK
Import the pure TypeScript engine (`src/core/cloakline.ts` + `src/core/crypto.ts` via `src/index.ts`) directly into any Node.js 20+, Browser, Deno, or Edge app:

```ts
import {
  redactForExternal,
  restoreText,
  scrubCsv,
  encryptVault,
  decryptVaultWithMetadata,
  buildSaltedAuditReport,
} from './src/index';

// 1. Safe-by-default AI redaction: safePayload contains ZERO raw secrets or originalText
const { safePayload, localVault } = redactForExternal(rawStackTrace, {
  mode: 'token', // 'token' | 'mask' | 'block'
  entropyThreshold: 3.6,
});

// Send safePayload.redactedText (or safePayload) to your external AI / API...

// 2. Persist the local vault encrypted at rest with AES-256-GCM (PBKDF2-SHA256 600k iterations)
const encryptedVault = await encryptVault(localVault.entries, 'your-12plus-char-passphrase!', {
  sessionId: localVault.sessionId,
});

// 3. Decrypt locally and restore with strict session verification
const unlocked = await decryptVaultWithMetadata(encryptedVault, 'your-12plus-char-passphrase!');
const restored = restoreText(
  externalReplyWithTokens,
  {
    schema: 'cloakline.session.vault.v1',
    sessionId: unlocked.sessionId ?? '',
    createdAt: unlocked.createdAt,
    entries: unlocked.entries,
  },
  { expectedSessionId: safePayload.sessionId },
);

// 4. Scrub CSV data preserving cross-row tokens and neutralizing spreadsheet formulas
const cleanTable = scrubCsv(rawCsvString, { mode: 'token' });
```

---

## Built-In Detectors (17 High-Signal Rules)

| Category | Detector | Token | Verification / Guard | Reference Controls |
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
| **Identity** | Email Address | `<EMAIL_N>` | Bounded email matcher | GDPR, HIPAA |
| **Identity** | Phone Number | `<PHONE_N>` | International `+E.164` & NA formats | GDPR, HIPAA |
| **Network** | IPv4 Address | `<IP_N>` | Valid 0–255 octets (ignores loopback) | GDPR, SOC 2 |

---

## Project Structure

```text
.
├── src/
│   ├── core/
│   │   ├── cloakline.ts         # Zero-dependency redaction, ReDoS guard, safe AI output, CSV & audit engine
│   │   ├── crypto.ts            # Web Crypto AES-256-GCM + AAD vault encryption & full 256-bit salted SHA-256
│   │   ├── vaultFile.ts         # Node.js atomic 0600 encrypted vault storage & symlink protection
│   │   ├── cloakline.test.ts    # Automated security, crypto, ReDoS, CSV, SDK & CLI test suite
│   │   └── samples.ts           # Deterministic synthetic demo payloads & CSV dataset
│   ├── components/
│   │   ├── WorkbenchView.tsx    # Live Scrub, Encrypted Vault Export/Unlock & Restore UI
│   │   ├── CsvScrubberView.tsx  # Column exposure profiler & CSV sanitizer
│   │   ├── PolicyStudioView.tsx # Built-in toggles, entropy slider, Import/Export policy JSON
│   │   ├── AuditReportView.tsx  # Ephemeral 256-bit salted SHA-256 evidence record generator
│   │   └── CodexOssKitView.tsx  # Open-source launch checklist & maintainer kit
│   ├── cli.ts                   # Stdin/stdout CLI (`scrub`, `restore`, `scrub-csv`)
│   ├── index.ts                 # Library barrel export
│   └── App.tsx                  # Main workspace shell
├── docs/
│   ├── screenshots/             # Real product screenshots rendered in README
│   └── ci-workflow.yml          # Ready-to-enable GitHub Actions CI + secret-hygiene workflow
├── .github/
│   ├── ISSUE_TEMPLATE/          # Bug report & new detector rule templates
│   └── pull_request_template.md # Security & test verification PR checklist
├── SECURITY.md                  # Complete threat model, KDF rationale, limitations & disclosure
├── CONTRIBUTING.md              # Guide for adding new detector rules safely
└── LICENSE                      # MIT License
```

---

## Testing & Verification

```bash
# Run core engine, cryptography, ReDoS, CSV, SDK, and CLI security tests
npm test

# TypeScript strict type-check
npm run lint

# Production build
npm run build
```

## Contributing

Contributions for regional PII detectors (EU VAT, UK NINO, National IDs), fuzz testing, MCP / IDE integrations, and independent security reviews are welcome! Read [CONTRIBUTING.md](./CONTRIBUTING.md) and [SECURITY.md](./SECURITY.md) to get started.

## License

MIT — Copyright (c) 2026 Cloakline Contributors. See [LICENSE](./LICENSE).
