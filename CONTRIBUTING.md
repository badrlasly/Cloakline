# Contributing to Cloakline

Thank you for helping make local privacy tooling simpler and safer for developers and small businesses.

## Adding a New Detector Rule

1. Add the rule definition in `BUILT_IN_RULES` inside `src/core/cloakline.ts`.
2. Ensure the regular expression avoids catastrophic backtracking (ReDoS) and prefers explicit boundaries or checksum validators (`luhnCheck`, `ibanCheck`, `shannonEntropy`).
3. Map the rule to the appropriate compliance frameworks (`GDPR`, `SOC2`, `PCI-DSS`, `HIPAA`).
4. Add both positive matches and negative false-positive guards in `src/core/cloakline.test.ts`.

## Verification Checklist Before Opening a PR

```bash
npx tsx --test src/core/cloakline.test.ts
npm run lint
npm run build
```

All pull requests must pass unit tests, TypeScript checks, and production build verification.
