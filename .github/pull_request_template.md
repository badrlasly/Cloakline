## Summary

<!-- Briefly describe what this pull request changes and why. -->

## Verification Checklist

- [ ] `npm test` passes (`src/core/cloakline.test.ts`)
- [ ] `npm run lint` passes with zero TypeScript errors
- [ ] `npm run build` succeeds cleanly
- [ ] No raw real secrets or real PII included in test fixtures or screenshots
- [ ] Any new regex rule avoids catastrophic backtracking (ReDoS) and includes positive + negative tests
