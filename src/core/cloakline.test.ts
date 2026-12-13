import test from 'node:test';
import assert from 'node:assert/strict';
import {
  luhnCheck,
  ibanCheck,
  shannonEntropy,
  isValidNonLoopbackIpv4,
  validateCustomRegex,
  redactText,
  restoreText,
  parseCsv,
  scrubCsv,
  generateAuditMarkdown,
  generateAuditJson,
} from './cloakline';

test('luhnCheck accepts valid cards and rejects random 16-digit IDs', () => {
  assert.equal(luhnCheck('4532 0151 1283 0366'), true);
  assert.equal(luhnCheck('4532-0151-1283-0366'), true);
  assert.equal(luhnCheck('9999000011112222'), false);
  assert.equal(luhnCheck('0000000000000000'), false);
  assert.equal(luhnCheck('12345'), false);
});

test('ibanCheck validates ISO 13616 Mod-97 checksums accurately', () => {
  assert.equal(ibanCheck('DE89 3704 0044 0532 0130 00'), true);
  assert.equal(ibanCheck('GB29 NWBK 6016 1331 9268 19'), true);
  assert.equal(ibanCheck('FR76 3000 6000 0112 3456 7890 189'), true);
  assert.equal(ibanCheck('DE89 3704 0044 0532 0130 01'), false);
  assert.equal(ibanCheck('XX00 1234 5678 9012'), false);
});

test('shannonEntropy distinguishes random secrets from low-entropy placeholders', () => {
  const high = shannonEntropy('whsec_89aF7kL2mN4pQ6rS1tU3vW5xY7zB');
  const low = shannonEntropy('aaaaaaaaaaaaaaaaaaaaaaaa');
  assert.ok(high > 4.2, `Expected high entropy > 4.2, got ${high}`);
  assert.equal(low, 0);
});

test('isValidNonLoopbackIpv4 filters out loopback and invalid octets', () => {
  assert.equal(isValidNonLoopbackIpv4('10.42.8.19'), true);
  assert.equal(isValidNonLoopbackIpv4('198.51.100.42'), true);
  assert.equal(isValidNonLoopbackIpv4('127.0.0.1'), false);
  assert.equal(isValidNonLoopbackIpv4('0.0.0.0'), false);
  assert.equal(isValidNonLoopbackIpv4('999.10.2.1'), false);
});

test('redactText + restoreText round-trips deterministically with shared tokens', () => {
  const syntheticKey = ['sk', 'proj', '9aK2mPx7QrT4vW8yB1nC5dF3gH6jL0zX4qR8tV2wN9'].join('-');
  const input =
    `Contact alice@example.com or CC alice@example.com with key ${syntheticKey} and card 4532 0151 1283 0366.`;
  const result = redactText(input, { mode: 'token' });

  assert.equal(result.stats.totalFindings, 4);
  assert.equal(result.stats.uniqueValues, 3);
  assert.ok(result.redactedText.includes('<EMAIL_1>'));
  assert.ok(!result.redactedText.includes('alice@example.com'));
  assert.ok(!result.redactedText.includes(syntheticKey));
  assert.ok(result.redactedText.includes('<CARD_1>'));

  // Same email repeated twice gets the same token
  const occurrences = result.redactedText.match(/<EMAIL_1>/g) ?? [];
  assert.equal(occurrences.length, 2);

  // Full lossless round-trip restoration
  const restored = restoreText(result.redactedText, result.vault);
  assert.equal(restored.restoredText, input);
  assert.equal(restored.restoredCount, 4);
  assert.deepEqual(restored.unresolvedTokens, []);
});

test('redactText supports custom rules and mask/block modes', () => {
  const customRules = [
    {
      id: 'custom_inv',
      name: 'Invoice Reference',
      tokenPrefix: 'INVOICE',
      severity: 'high' as const,
      patternSource: '\\bINV-[0-9]{6}\\b',
      description: 'Internal invoice code',
      enabled: true,
    },
  ];
  const resToken = redactText('Refund approved for INV-884210 (bob@acme.io)', {
    mode: 'token',
    customRules,
  });
  assert.equal(resToken.redactedText, 'Refund approved for <INVOICE_1> (<EMAIL_1>)');

  const resMask = redactText('Email bob@acme.io card 4532 0151 1283 0366', { mode: 'mask' });
  assert.ok(resMask.redactedText.includes('b***b@acme.io'));
  assert.ok(resMask.redactedText.includes('•••• •••• •••• 0366'));

  const resBlock = redactText('Email bob@acme.io', { mode: 'block' });
  assert.equal(resBlock.redactedText, 'Email [REDACTED_EMAIL]');
});

test('validateCustomRegex catches empty or malformed patterns', () => {
  assert.equal(validateCustomRegex('').valid, false);
  assert.equal(validateCustomRegex('([unclosed').valid, false);
  assert.equal(validateCustomRegex('a*').valid, false);
  assert.equal(validateCustomRegex('INV-[0-9]{6}').valid, true);
});

test('scrubCsv parses quoted CSV cells and maintains cross-row token consistency', () => {
  const csv = [
    'id,email,notes',
    '1,alice@acme.io,"Primary contact, alice@acme.io"',
    '2,bob@acme.io,"Escalated to alice@acme.io"',
  ].join('\n');

  const rows = parseCsv(csv);
  assert.equal(rows.length, 3);
  assert.equal(rows[1][2], 'Primary contact, alice@acme.io');

  const scrubbed = scrubCsv(csv, { mode: 'token' });
  assert.equal(scrubbed.totalFindings, 4);
  assert.equal(scrubbed.vault.length, 2);
  assert.equal(scrubbed.scrubbedRows[0][1], '<EMAIL_1>');
  assert.equal(scrubbed.scrubbedRows[1][2], 'Escalated to <EMAIL_1>');
  assert.equal(scrubbed.columnSummaries[1].findingsCount, 2);
});

test('audit certificates never leak raw secrets in Markdown or JSON outputs', () => {
  const secret = ['sk', 'proj', '9aK2mPx7QrT4vW8yB1nC5dF3gH6jL0zX4qR8tV2wN9'].join('-');
  const email = 'founder@secretstartup.io';
  const result = redactText(`Key=${secret} Contact=${email}`, { mode: 'token' });

  const md = generateAuditMarkdown(result, {
    sourceLabel: 'Unit Test Run',
    timestampIso: '2026-12-13T18:00:00Z',
  });
  const json = generateAuditJson(result, {
    sourceLabel: 'Unit Test Run',
    timestampIso: '2026-12-13T18:00:00Z',
  });

  assert.ok(!md.includes(secret), 'Markdown audit report must never contain raw secret');
  assert.ok(!md.includes(email), 'Markdown audit report must never contain raw email');
  assert.ok(md.includes('<OPENAI_KEY_1>'));
  assert.ok(!json.includes(secret), 'JSON audit report must never contain raw secret');
  assert.ok(json.includes('"schema": "cloakline.audit.v1"'));
});
