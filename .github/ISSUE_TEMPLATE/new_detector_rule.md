name: New Detector Rule Request
description: Propose a new built-in secret, API token, or regional PII detector rule
labels: ["enhancement", "detector"]
body:
  - type: input
    id: rule_name
    attributes:
      label: Detector name
      placeholder: e.g. EU VAT Number, Anthropic API Key, Twilio Secret
    validations:
      required: true
  - type: textarea
    id: pattern
    attributes:
      label: Format / Checksum Specification
      description: Include pattern format, checksum algorithm (if any), and 2-3 fake test examples.
    validations:
      required: true
  - type: checkboxes
    id: frameworks
    attributes:
      label: Relevant compliance frameworks
      options:
        - label: GDPR
        - label: SOC 2
        - label: PCI-DSS
        - label: HIPAA
