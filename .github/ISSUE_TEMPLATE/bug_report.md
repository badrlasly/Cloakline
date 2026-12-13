name: Bug Report
description: Report a detector false positive/negative, UI issue, or CLI bug
labels: ["bug"]
body:
  - type: textarea
    id: summary
    attributes:
      label: What happened?
      description: Describe the issue clearly. Do NOT paste real production secrets or real customer PII.
    validations:
      required: true
  - type: textarea
    id: reproduction
    attributes:
      label: Minimal sanitized reproduction
      placeholder: Paste a fake/sanitized input string and expected vs. actual output
    validations:
      required: true
  - type: dropdown
    id: surface
    attributes:
      label: Where did this occur?
      options:
        - Web Workbench
        - CSV File Scrubber
        - Core Engine (src/core/cloakline.ts)
        - CLI (src/cli.ts)
    validations:
      required: true
