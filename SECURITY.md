# Security Policy & Threat Model

## 1. Privacy & Local Execution Architecture

Cloakline is designed as a **local-first** redaction engine and workbench:

- **What Remains Local:** All raw input text, CSV contents, secret detections, and reversible token mappings are processed strictly inside local memory (browser tab memory or local Node.js process). The web workbench loads no external font CDNs, telemetry scripts, or remote APIs—every page load makes zero outbound network requests.
- **Browser Persistence Boundary:** Browser `localStorage` stores **only** non-secret detection policy preferences (`disabledRuleIds`, `entropyThreshold`, `allowlist`, and validated `customRules`). Raw source inputs, scrubbed outputs, vault mappings, and passphrases are never persisted to `localStorage` or `sessionStorage`.
- **Zero-Dependency Core Engine:** `src/core/cloakline.ts` and `src/core/crypto.ts` use standard TypeScript and the platform Web Crypto API (`crypto.subtle`) with zero third-party runtime dependencies.

## 2. Mapping Vault Cryptography & Key Management

A tokenized document combined with its mapping table is a ready-made re-identification key. Cloakline treats every mapping vault as a high-value secret store:

- **Encryption at Rest:** Plaintext vault exports are disabled in both the Workbench and CLI. Persisted `.cloakvault` files (`cloakline.vault.enc.v2`) are encrypted using **AES-256-GCM** (128-bit authentication tag, random 96-bit IV per write) with **Additional Authenticated Data (AAD)** binding `schema`, `KDF algorithm/hash/iterations`, `cipher`, and `sessionId` so tampering with either ciphertext or header metadata fails verification.
- **Key Derivation & Rationale:** Keys are derived from user passphrases using **PBKDF2-HMAC-SHA256** with **600,000 iterations** (per OWASP 2023+ recommendations) and a fresh cryptographically random 128-bit salt.
  - *Why PBKDF2-SHA256 instead of Argon2id or scrypt?* Standard Web Crypto (`crypto.subtle`) across browsers, Node.js, Deno, and Edge runtimes does not yet natively provide Argon2id or scrypt. Using PBKDF2-HMAC-SHA256 at 600,000 iterations preserves a zero-dependency, native-crypto core without shipping unverified JS/WASM crypto libraries. For high-risk offline-attack threat models, users should pair Cloakline with a high-entropy 16+ character passphrase or OS keychain / HSM storage.
- **Passphrase Policy & KDF Bounds:** Passphrases must be at least **12 non-whitespace characters** with at least **4 distinct characters**, are never logged or echoed in error messages, and temporary `Uint8Array` key/plaintext buffers are zero-filled (`fill(0)`) in `finally` blocks after use. On decryption, Cloakline strictly enforces `100,000 <= iterations <= 2,000,000` (and validates exact salt/IV byte lengths and cipher fields) to block both downgrade attacks and malicious KDF CPU denial-of-service vaults.
- **CLI File Storage Safety:** `writeEncryptedVaultFileAtomic` writes to an exclusive (`O_CREAT | O_EXCL`, `0600`) sibling temp file, `fsync`s, atomically renames over the destination, enforces `0600` permissions even on pre-existing files (POSIX), refuses to read or overwrite symbolic links, and removes temporary files on error. On Windows, rely on NTFS user-profile ACLs and BitLocker/full-disk encryption since POSIX mode bits do not govern Windows ACLs.
- **Git Exclusion:** `.gitignore` excludes `*.cloakvault`, `*.cloakvault.tmp`, `*.vault.json`, `*cloakline-vault*.json`, `*token-map*.json`, `*.pem`, and `*.key`. Note that `.gitignore` does not remove files that were already committed to Git history.

## 3. Protection Boundaries: What Cloakline Protects Against vs. Does Not

### What Cloakline Mitigates
- Accidental leakage of common structured credentials and PII (17 built-in detectors + validated custom rules) when pasting logs, `.env` files, JSON payloads, or CSV exports into external AI tools or support tickets.
- Accidental serialization of `originalText` or raw findings to external APIs when using `redactForExternal()` or `toSafeOutput()`.
- Token collision / substitution attacks (pre-existing `<TOKEN_N>` literals in untrusted text are skipped during allocation) and nested placeholder re-expansion (single-pass replacement).
- Accidental cross-session restoration when verifying `expectedSessionId` / CLI `--expected-session`.
- Common ReDoS constructs in custom regex rules (nested quantifiers, quantified alternations, backreferences, excessive repetition/nesting, and adversarial canary probes) plus input-size (`2M` chars) and per-rule time budgets.
- Spreadsheet formula injection (`=`, `+`, `-`, `@`, tab/newline/whitespace-prefixed formulas) on CSV export.
- Brute-force reversal or cross-report correlation of audit fingerprints (full 256-bit SHA-256 digests with ephemeral 256-bit random salt discarded immediately after report generation).

### What Cloakline Does NOT Protect Against
- **Novel or Unstructured Secrets:** Free-form prose secrets, custom proprietary token formats without a custom rule, or images/screenshots cannot be guaranteed to be caught by pattern/entropy detectors. Always review scrubbed output before sharing sensitive material.
- **Compromised Host / Browser Extensions:** Cloakline runs inside your local OS and browser process. Malware, keyloggers, clipboard monitors, or malicious browser extensions with DOM access can read plaintext before redaction.
- **JavaScript String Immutability:** While temporary `Uint8Array` buffers in `crypto.ts` are zero-filled after use, JavaScript strings are immutable and remain in V8 heap memory until garbage collected.
- **Single-Threaded JS Regex Interruptibility:** JavaScript cannot preemptively interrupt a single `RegExp.exec()` call mid-backtrack without Worker/subprocess isolation. Cloakline mitigates this through static structural ReDoS rejection, canary probes, pattern length/nesting caps, and input length caps.
- **Regulatory Certification or Authorization:** Generating a Cloakline sanitization evidence record (`cloakline.audit.v2`) documents what rules ran and what tokens were substituted—it does **not** certify GDPR, SOC 2, PCI-DSS, or HIPAA compliance, nor does it prove that sharing the original data with an external vendor was authorized by your organization.

## 4. Vault Backup & Operational Hygiene

1. Keep `.cloakvault` files out of Git repositories, shared drives, and unencrypted cloud sync folders.
2. Delete `.cloakvault` files once the short-lived debugging or AI editing session is complete.
3. Pass CLI secrets via `CLOAKLINE_PASSPHRASE` or a `0600` `--passphrase-file` rather than `--passphrase` on the command line (which can appear in shell history and process listings).
4. Store long-lived vault passphrases in a dedicated password manager and enable full-disk encryption (FileVault / BitLocker / LUKS) on developer workstations.

## 5. Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.3.x` (main) | Yes |
| `0.2.x` / `0.1.x` | Upgrade to `0.3.x` |

## 6. Reporting a Vulnerability

If you discover a detector bypass, ReDoS vector, vault cryptography flaw, CLI path/permission issue, or raw secret leak:

1. Please **do not** open a public GitHub issue with live exploit payloads.
2. Report privately via GitHub Security Advisories on this repository.
3. Include a minimal sanitized reproduction input, expected behavior, and observed output.

We aim to acknowledge reports within 48 hours and publish a patched release with regression tests in `src/core/cloakline.test.ts`.
