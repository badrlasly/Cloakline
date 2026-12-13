# Security Policy

## Privacy & Threat Model Architecture

Cloakline executes 100% locally in the user's browser or Node.js process.

- **Zero External Network Calls:** The core engine (`src/core/cloakline.ts`, `src/core/crypto.ts`) has zero external runtime dependencies, and the web workbench loads no external font CDNs, analytics, or remote APIs.
- **Mapping Vault Treated as a Secret Store:** A placeholder token combined with a mapping file is a re-identification key. Cloakline keeps vaults in memory only during a session and refuses plaintext vault exports. Persisted vaults (`.cloakvault`) are encrypted at rest with **AES-256-GCM** using a key derived via **PBKDF2-SHA256 (310,000 iterations, random 128-bit salt, random 96-bit IV)**, written with `0600` file permissions on CLI, and excluded from version control via `.gitignore`.
- **Token Collision / Substitution Defense:** Pre-existing `<TOKEN_N>` literals present in untrusted input are scanned before allocation and skipped so `restoreText()` cannot be tricked into substituting real secrets into untrusted text.
- **Ephemeral Salted SHA-256 Evidence Records:** Audit reports (`cloakline.audit.v2`) record active rules applied and per-report randomly salted SHA-256 fingerprints whose 256-bit salt is discarded immediately after generation, preventing brute-force lookup or cross-report correlation. Audit records document sanitization handling only—they do not constitute legal certification or prove sharing the source input was authorized.
- **CSV Formula Neutralization (CWE-1236):** Exported CSV cells beginning with `=`, `+`, `-`, `@`, `\t`, or `\r` (excluding plain numeric negatives like `-42.50`) are neutralized by default.

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.2.x` (main) | Yes |
| `0.1.x` | Upgrade to `0.2.x` |

## Reporting a Vulnerability

If you discover a detector bypass, Regular Expression Denial of Service (ReDoS) vector, vault cryptography flaw, or raw secret leak in audit output:

1. Please **do not** open a public GitHub issue with live exploit payloads.
2. Report privately via GitHub Security Advisories on this repository.
3. Include a minimal sanitized reproduction input, expected behavior, and observed output.

We aim to acknowledge reports within 48 hours and publish a patched release with regression tests in `src/core/cloakline.test.ts`.
