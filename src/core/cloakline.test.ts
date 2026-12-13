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
  neutralizeCsvFormula,
  scrubCsv,
  buildSaltedAuditReport,
} from './cloakline';
import { decryptVault, encryptVault } from './crypto';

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
  assert.equal(result.stats.truncated, false);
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

test('token collision / substitution attack is blocked when input contains literal tokens', () => {
  const realKey = ['sk', 'proj', '9aK2mPx7QrT4vW8yB1nC5dF3gH6jL0zX4qR8tV2wN9'].join('-');
  const hostileInput = `Untrusted comment mentions <OPENAI_KEY_1> while real secret is ${realKey}`;

  const result = redactText(hostileInput, { mode: 'token' });

  // Engine must skip <OPENAI_KEY_1> and assign <OPENAI_KEY_2> to the real key
  assert.ok(result.redactedText.includes('<OPENAI_KEY_2>'));
  assert.equal(result.vault[0].token, '<OPENAI_KEY_2>');

  // Restoring must NOT inject the real secret into the untrusted <OPENAI_KEY_1> literal
  const restored = restoreText(result.redactedText, result.vault);
  assert.equal(restored.restoredText, hostileInput);
  assert.equal(restored.restoredCount, 1);
  assert.deepEqual(restored.unresolvedTokens, ['<OPENAI_KEY_1>']);
});

test('large input with > 5,000 sensitive matches is scrubbed completely without silent truncation', () => {
  const lines: string[] = [];
  for (let i = 0; i < 5010; i += 1) {
    lines.push(`user${i}@example.org`);
  }
  const bigInput = lines.join('\n');
  const result = redactText(bigInput, { mode: 'token' });

  assert.equal(result.stats.totalFindings, 5010);
  assert.equal(result.stats.uniqueValues, 5010);
  assert.equal(result.stats.truncated, false);
  assert.ok(!result.redactedText.includes('user5009@example.org'));
  assert.ok(result.redactedText.includes('<EMAIL_5010>'));
});

test('detects Anthropic API keys distinctly from OpenAI keys and catches camelCase JSON secrets', () => {
  const anthropicKey = ['sk', 'ant', 'api03', '9xK2mPq7VrT4wZ8yB1nC5dF3gH6jL0'].join('-');
  const openaiKey = ['sk', 'proj', '4zR8tV2wN9qM3kP7yB1nC5dF3gH6jL0'].join('-');
  const payload = JSON.stringify({
    anthropic: anthropicKey,
    openai: openaiKey,
    apiKey: 'v9K2mPx7QrT4vW8yB1nC5dF3gH6jL0',
    clientSecret: 'cS8mN4pQ6rS1tU3vW5xY7zB9aF7kL2',
    accessToken: 'aT3vW5xY7zB9aF7kL2mN4pQ6rS1tU8',
  });

  const result = redactText(payload, { mode: 'token' });

  assert.ok(result.redactedText.includes('<ANTHROPIC_KEY_1>'));
  assert.ok(result.redactedText.includes('<OPENAI_KEY_1>'));
  assert.ok(!result.redactedText.includes(anthropicKey));
  assert.ok(!result.redactedText.includes(openaiKey));
  assert.ok(!result.redactedText.includes('v9K2mPx7QrT4vW8yB1nC5dF3gH6jL0'));
  assert.ok(!result.redactedText.includes('cS8mN4pQ6rS1tU3vW5xY7zB9aF7kL2'));
  assert.ok(!result.redactedText.includes('aT3vW5xY7zB9aF7kL2mN4pQ6rS1tU8'));

  const anthropicVault = result.vault.find((v) => v.token === '<ANTHROPIC_KEY_1>');
  assert.equal(anthropicVault?.ruleId, 'anthropic_key');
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

test('scrubCsv parses quoted CSV cells, maintains cross-row tokens, and neutralizes CWE-1236 formulas', () => {
  assert.equal(neutralizeCsvFormula('=HYPERLINK("https://evil.test","click")'), `'=HYPERLINK("https://evil.test","click")`);
  assert.equal(neutralizeCsvFormula('-42.50'), '-42.50');
  assert.equal(neutralizeCsvFormula('+cmd|/C calc'), `'+cmd|/C calc`);

  const csv = [
    'id,email,balance,notes',
    '1,alice@acme.io,-42.50,"Primary contact, alice@acme.io"',
    '2,bob@acme.io,100.00,"=HYPERLINK(""https://evil.test"",""alice@acme.io"")"',
  ].join('\n');

  const rows = parseCsv(csv);
  assert.equal(rows.length, 3);
  assert.equal(rows[1][3], 'Primary contact, alice@acme.io');

  const scrubbed = scrubCsv(csv, { mode: 'token' });
  assert.equal(scrubbed.totalFindings, 4);
  assert.equal(scrubbed.vault.length, 2);
  assert.equal(scrubbed.scrubbedRows[0][1], '<EMAIL_1>');
  assert.equal(scrubbed.columnSummaries[1].findingsCount, 2);
  // Formula cell must be prefixed with leading apostrophe in serialized CSV output while -42.50 stays untouched
  assert.ok(scrubbed.scrubbedCsv.includes("'=HYPERLINK("));
  assert.ok(scrubbed.scrubbedCsv.includes(',-42.50,'));
});

test('AES-256-GCM encrypted vault round-trips cleanly and rejects weak/wrong passphrases or tampering', async () => {
  const secret = ['sk', 'proj', '9aK2mPx7QrT4vW8yB1nC5dF3gH6jL0zX4qR8tV2wN9'].join('-');
  const result = redactText(`api=${secret} user=ops@northwind.eu`, { mode: 'token' });

  await assert.rejects(() => encryptVault(result.vault, 'short'), /at least 8 characters/i);

  const encrypted = await encryptVault(result.vault, 'correct-horse-battery-staple');
  assert.equal(encrypted.schema, 'cloakline.vault.enc.v1');
  assert.equal(encrypted.cipher.algorithm, 'AES-GCM');
  assert.equal(encrypted.cipher.keyLength, 256);
  assert.ok(!JSON.stringify(encrypted).includes(secret));
  assert.ok(!JSON.stringify(encrypted).includes('ops@northwind.eu'));

  const decrypted = await decryptVault(encrypted, 'correct-horse-battery-staple');
  assert.deepEqual(decrypted, result.vault);

  await assert.rejects(
    () => decryptVault(encrypted, 'wrong-passphrase-value'),
    /Decryption failed/i,
  );

  const tampered = {
    ...encrypted,
    ciphertext: `A${encrypted.ciphertext.slice(1)}`,
  };
  await assert.rejects(
    () => decryptVault(tampered, 'correct-horse-battery-staple'),
    /Decryption failed/i,
  );
});

test('salted SHA-256 audit reports never leak raw secrets, differ across runs, and include scope notice', async () => {
  const secret = ['sk', 'proj', '9aK2mPx7QrT4vW8yB1nC5dF3gH6jL0zX4qR8tV2wN9'].join('-');
  const email = 'founder@secretstartup.io';
  const result = redactText(`Key=${secret} Contact=${email}`, { mode: 'token' });

  const reportA = await buildSaltedAuditReport(result, {
    sourceLabel: 'Unit Test Run A',
    timestampIso: '2026-12-13T18:00:00Z',
    activeRuleIds: ['openai_key', 'email_address'],
  });
  const reportB = await buildSaltedAuditReport(result, {
    sourceLabel: 'Unit Test Run B',
    timestampIso: '2026-12-13T18:01:00Z',
    activeRuleIds: ['openai_key', 'email_address'],
  });

  assert.equal(reportA.schema, 'cloakline.audit.v2');
  assert.ok(!reportA.markdown.includes(secret), 'Markdown audit report must never contain raw secret');
  assert.ok(!reportA.markdown.includes(email), 'Markdown audit report must never contain raw email');
  assert.ok(!reportA.json.includes(secret), 'JSON audit report must never contain raw secret');
  assert.ok(reportA.markdown.includes('<OPENAI_KEY_1>'));
  assert.ok(reportA.scopeDisclaimer.toLowerCase().includes('authorized'));
  assert.deepEqual(reportA.rulesApplied, ['openai_key', 'email_address']);

  // Ephemeral random salt ensures identical secrets produce different SHA-256 fingerprints across reports
  assert.ok(reportA.entities[0].fingerprint.startsWith('sha256_'));
  assert.notEqual(reportA.entities[0].fingerprint, reportB.entities[0].fingerprint);
});
