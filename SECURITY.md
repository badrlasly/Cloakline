# Security Policy

## Privacy Architecture Guarantee

Cloakline executes 100% locally in the user's browser or Node.js process. The core engine (`src/core/cloakline.ts`) has zero external runtime dependencies and makes zero network requests. Audit certificates emit non-reversible fingerprints and counts only—never raw secrets or PII.

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.1.x` (main) | Yes |

## Reporting a Vulnerability

If you discover a detector bypass, Regular Expression Denial of Service (ReDoS) vector, or raw secret leak in audit output:

1. Please **do not** open a public GitHub issue with live exploit payloads.
2. Report privately via GitHub Security Advisories on this repository.
3. Include a minimal sanitized reproduction input, expected behavior, and observed output.

We aim to acknowledge reports within 48 hours and publish a patched release with regression tests in `src/core/cloakline.test.ts`.
