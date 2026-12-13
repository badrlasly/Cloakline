export interface SamplePreset {
  id: string;
  label: string;
  subtitle: string;
  content: string;
  sampleAiReply: string;
}

// Assemble synthetic test tokens at runtime so static secret scanners / GitHub Push Protection
// never mistake demo fixtures for leaked production credentials.
const DEMO_OPENAI = ['sk', 'proj', '9aK2mPx7QrT4vW8yB1nC5dF3gH6jL0zX4qR8tV2wN9'].join('-');
const DEMO_STRIPE = ['sk', 'live', '51Nx92kLmPqR8vT4wXyZ2aB6cD8eF'].join('_');
const DEMO_AWS = ['AKIA', 'IOSFODNN7EXAMPLE'].join('');
const DEMO_WEBHOOK = ['whsec', '89aF7kL2mN4pQ6rS1tU3vW5xY7zB'].join('_');
const DEMO_JWT = [
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9',
  'eyJzdWIiOiJ1c3JfODkyMSIsInJvbGUiOiJhZG1pbiJ9',
  '9kL2mN8pQ4rS7tU1vW3xY5zA6bC',
].join('.');
const DEMO_GITHUB = ['ghp', '7kL9mN2pQ4rS6tU8vW0xY2zA4bC6dE8fG0hI'].join('_');
const DEMO_SLACK = ['xoxb', '123456789012', '987654321098', 'AbCdEfGhIjKlMnOpQrStUvWx'].join('-');
const DEMO_GCP = ['AIza', 'SyD4kL9mN2pQ4rS6tU8vW0xY2zA4bC6dE8f'].join('');
const DEMO_PEM_HEADER = ['-----BEGIN', 'RSA', 'PRIVATE', 'KEY-----'].join(' ');
const DEMO_PEM_FOOTER = ['-----END', 'RSA', 'PRIVATE', 'KEY-----'].join(' ');
const DEMO_DB_URI = [
  'postgresql://',
  'billing_admin',
  ':',
  'Tr9#kLm29!xQp',
  '@db-prod-eu.internal:5432/ledger',
].join('');

export const SAMPLE_PRESETS: SamplePreset[] = [
  {
    id: 'stacktrace_env',
    label: 'Production Stack Trace & .env',
    subtitle: 'API keys, Postgres URI, JWT, and developer email before pasting into an AI chat',
    content: `[2026-12-13T17:42:09Z] ERROR PaymentWorker: connection timeout on replica 10.42.8.19
  at Pool.connect (/srv/billing/src/db.ts:44:12)
  dsn="${DEMO_DB_URI}"
  customer_email="elena.rostova@northwind-logistics.eu"
  support_cc="elena.rostova@northwind-logistics.eu"
  auth_header="Bearer ${DEMO_JWT}"

# Loaded from .env.production
OPENAI_API_KEY=${DEMO_OPENAI}
STRIPE_SECRET_KEY=${DEMO_STRIPE}
AWS_ACCESS_KEY_ID=${DEMO_AWS}
WEBHOOK_SIGNING_SECRET=${DEMO_WEBHOOK}`,
    sampleAiReply: `Root cause: Your connection pool in /srv/billing/src/db.ts exhausted available sockets against <IP_1>.

Recommended fix:
1. Append ?pool_timeout=15&connection_limit=20 to <DB_URI_1>.
2. Keep <STRIPE_KEY_1> and <OPENAI_KEY_1> out of exception loggers by adding a serializer filter.
3. Notify <EMAIL_1> once the retry worker drains the dead-letter queue.`,
  },
  {
    id: 'support_ticket',
    label: 'Customer Support & Billing JSON',
    subtitle: 'Luhn-valid card, IBAN, SSN, and phone numbers in a support payload',
    content: `{
  "ticket_id": "SUP-2026-9941",
  "customer": {
    "name": "Marcus Vance",
    "email": "m.vance@veridianhealth.org",
    "phone": "+1 (415) 890-2341",
    "ssn": "412-55-8931",
    "client_ip": "198.51.100.42"
  },
  "billing": {
    "card_number": "4532 0151 1283 0366",
    "sepa_iban": "DE89 3704 0044 0532 0130 00",
    "order_ref": "9999000011112222"
  },
  "note": "Chargeback dispute raised by m.vance@veridianhealth.org; callback requested at +1 (415) 890-2341."
}`,
    sampleAiReply: `Summary for Ticket SUP-2026-9941:
- Contact <EMAIL_1> or call <PHONE_1> to verify the dispute on card <CARD_1>.
- If issuing a SEPA refund, verify account <IBAN_1> and log identity check against <SSN_1>.
- Note: Order reference 9999000011112222 was left intact because it failed Luhn card validation.`,
  },
  {
    id: 'github_ci_leak',
    label: 'CI/CD Pipeline Log & Keys',
    subtitle: 'GitHub PAT, Slack bot token, GCP key, and PEM private key excerpt',
    content: `Running deploy workflow on runner 172.16.4.88
export GITHUB_TOKEN=${DEMO_GITHUB}
export SLACK_BOT_TOKEN=${DEMO_SLACK}
export GOOGLE_MAPS_KEY=${DEMO_GCP}

${DEMO_PEM_HEADER}
MIIEowIBAAKCAQEA7VJTUt9Us8cKjMzEfYyjiWA4R4/M2bS1+fWIcPm15A2H12345
9kLmNpQrStUvWxYzAbCdEfGhIjKlMnOpQrStUvWxYzAbCdEfGhIjKlMnOpQrStUv
${DEMO_PEM_FOOTER}`,
    sampleAiReply: `Action required on runner <IP_1>:
- Revoke <GITHUB_TOKEN_1>, <SLACK_TOKEN_1>, and <GCP_KEY_1> immediately.
- Rotate the SSH signing key <PRIVATE_KEY_1> and store it in your CI secret vault.`,
  },
];

export const SAMPLE_CSV_DATASET = `customer_id,full_name,email,phone,iban,tax_id,plan_tier,notes
CUST-1041,Clara Lindholm,clara.lindholm@nordiccraft.se,+1 (206) 555-0194,DE89 3704 0044 0532 0130 00,382-44-1092,Business,Requested invoice copy to clara.lindholm@nordiccraft.se
CUST-1042,Devon Patel,devon@helio-labs.io,+1 (650) 555-0148,GB29 NWBK 6016 1331 9268 19,519-82-4410,Enterprise,API integration key ${DEMO_OPENAI}
CUST-1043,Hannah Al-Mansoor,hannah@meridianops.com,+1 (312) 555-0172,FR76 3000 6000 0112 3456 7890 189,224-19-8834,Starter,Billing card 4532-0151-1283-0366 updated from 203.0.113.17
CUST-1044,Tomasz Kowalski,t.kowalski@balticfreight.pl,+1 (404) 555-0129,DE89 3704 0044 0532 0130 00,601-33-7741,Business,Duplicate IBAN shared with parent holding company`;
