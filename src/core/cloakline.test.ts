import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import {
  luhnCheck,
  ibanCheck,
  shannonEntropy,
  isValidNonLoopbackIpv4,
  validateCustomRegex,
  redactText,
  redactForExternal,
  toSafeOutput,
  restoreText,
  parseCsv,
  neutralizeCsvFormula,
  scrubCsv,
  buildSaltedAuditReport,
} from './cloakline';
import {
  DEFAULT_PBKDF2_ITERATIONS,
  MIN_PASSPHRASE_LENGTH,
  decryptVault,
  decryptVaultWithMetadata,
  encryptVault,
  validateVaultPassphrase,
} from './crypto';
import {
  readEncryptedVaultFileSafe,
  writeEncryptedVaultFileAtomic,
} from './vaultFile';
import * as sdk from '../index';

const STRONG_PASS = 'Cloakline-Vault-Passphrase-2026!';

test('1. checksum and entropy validators distinguish valid financial/network tokens from noise', () => {
  assert.equal(luhnCheck('4532 0151 1283 0366'), true);
  assert.equal(luhnCheck('4532-0151-1283-0366'), true);
  assert.equal(luhnCheck('9999000011112222'), false);
  assert.equal(luhnCheck('0000000000000000'), false);
  assert.equal(luhnCheck('12345'), false);

  assert.equal(ibanCheck('DE89 3704 0044 0532 0130 00'), true);
  assert.equal(ibanCheck('GB29 NWBK 6016 1331 9268 19'), true);
  assert.equal(ibanCheck('FR76 3000 6000 0112 3456 7890 189'), true);
  assert.equal(ibanCheck('DE89 3704 0044 0532 0130 01'), false);

  assert.ok(shannonEntropy('demo_entropy_89aF7kL2mN4pQ6rS1tU3vW5xY7zB') > 4.2);
  assert.equal(shannonEntropy('aaaaaaaaaaaaaaaaaaaaaaaa'), 0);

  assert.equal(isValidNonLoopbackIpv4('10.42.8.19'), true);
  assert.equal(isValidNonLoopbackIpv4('127.0.0.1'), false);
  assert.equal(isValidNonLoopbackIpv4('0.0.0.0'), false);
  assert.equal(isValidNonLoopbackIpv4('999.10.2.1'), false);
});

test('2. AES-256-GCM encryption, passphrase strength validation, wrong passphrase, and AAD/ciphertext tampering', async () => {
  const secret = ['sk', 'proj', '9aK2mPx7QrT4vW8yB1nC5dF3gH6jL0zX4qR8tV2wN9'].join('-');
  const result = redactText(`api=${secret} user=ops@northwind.eu`, { mode: 'token' });

  // Weak/short passphrases must be rejected without echoing the passphrase
  assert.equal(validateVaultPassphrase('short12345').valid, false);
  assert.equal(validateVaultPassphrase('aaaaaaaaaaaa').valid, false);
  assert.equal(validateVaultPassphrase('            ').valid, false);
  await assert.rejects(
    () => encryptVault(result.vault, 'too-short'),
    (err: Error) => {
      assert.ok(err.message.includes(String(MIN_PASSPHRASE_LENGTH)));
      assert.ok(!err.message.includes('too-short'));
      return true;
    },
  );

  // Use 120,000 iterations in fast unit tests while also verifying default is 600,000
  assert.equal(DEFAULT_PBKDF2_ITERATIONS, 600_000);
  const encrypted = await encryptVault(result.vault, STRONG_PASS, {
    sessionId: result.sessionId,
    iterations: 120_000,
  });
  assert.equal(encrypted.schema, 'cloakline.vault.enc.v2');
  assert.equal(encrypted.sessionId, result.sessionId);
  assert.equal(encrypted.cipher.algorithm, 'AES-GCM');
  assert.equal(encrypted.cipher.keyLength, 256);
  assert.ok(!JSON.stringify(encrypted).includes(secret));
  assert.ok(!JSON.stringify(encrypted).includes('ops@northwind.eu'));

  // Round-trip decrypt with metadata
  const decryptedMeta = await decryptVaultWithMetadata(encrypted, STRONG_PASS);
  assert.deepEqual(decryptedMeta.entries, result.vault);
  assert.equal(decryptedMeta.sessionId, result.sessionId);
  assert.deepEqual(await decryptVault(encrypted, STRONG_PASS), result.vault);

  // Wrong passphrase fails
  await assert.rejects(
    () => decryptVault(encrypted, 'Wrong-Passphrase-999999!'),
    /Decryption failed/i,
  );

  // Ciphertext tampering fails authentication tag check
  const tamperedCipher = {
    ...encrypted,
    ciphertext: `${encrypted.ciphertext[0] === 'A' ? 'B' : 'A'}${encrypted.ciphertext.slice(1)}`,
  };
  await assert.rejects(() => decryptVault(tamperedCipher, STRONG_PASS), /Decryption failed/i);

  // AAD envelope metadata tampering (modifying sessionId in header) fails GCM verification
  const tamperedSession = {
    ...encrypted,
    sessionId: 'clk_attacker_forged_session_id',
  };
  await assert.rejects(() => decryptVault(tamperedSession, STRONG_PASS), /Decryption failed/i);
});

test('3. malformed vault rejection and KDF parameter DoS / downgrade bounds', async () => {
  const validBase = await encryptVault([], STRONG_PASS, { iterations: 120_000 });

  // KDF downgrade attack (< 100,000 iterations)
  await assert.rejects(
    () =>
      decryptVault(
        { ...validBase, kdf: { ...validBase.kdf, iterations: 1 } },
        STRONG_PASS,
      ),
    /outside safe bounds/i,
  );

  // KDF CPU DoS attack (> 2,000,000 iterations)
  await assert.rejects(
    () =>
      decryptVault(
        { ...validBase, kdf: { ...validBase.kdf, iterations: 99_999_999 } },
        STRONG_PASS,
      ),
    /outside safe bounds/i,
  );

  // Malformed schema, wrong cipher, wrong IV length, invalid base64
  await assert.rejects(() => decryptVault({ schema: 'unknown.v9' }, STRONG_PASS), /Unsupported/i);
  await assert.rejects(
    () =>
      decryptVault(
        { ...validBase, cipher: { ...validBase.cipher, algorithm: 'AES-CBC' } },
        STRONG_PASS,
      ),
    /Unsupported/i,
  );
  await assert.rejects(
    () =>
      decryptVault(
        { ...validBase, cipher: { ...validBase.cipher, iv: 'AAAA' } },
        STRONG_PASS,
      ),
    /IV length/i,
  );
  await assert.rejects(
    () =>
      decryptVault(
        { ...validBase, kdf: { ...validBase.kdf, salt: 'not!!valid!!base64' } },
        STRONG_PASS,
      ),
    /Malformed base64/i,
  );
});

test('4. atomic vault file storage enforces 0600 permissions on new & existing files and blocks symlinks', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cloakline-vault-test-'));
  try {
    const vaultPath = path.join(tmpDir, 'session.cloakvault');
    const encrypted = await encryptVault([], STRONG_PASS, { iterations: 120_000 });

    // Pre-create with loose 0644 permissions to prove existing files get tightened to 0600
    fs.writeFileSync(vaultPath, 'old-placeholder', { mode: 0o644 });
    if (process.platform !== 'win32') {
      fs.chmodSync(vaultPath, 0o644);
    }

    writeEncryptedVaultFileAtomic(vaultPath, encrypted);

    if (process.platform !== 'win32') {
      const mode = fs.statSync(vaultPath).mode & 0o777;
      assert.equal(mode, 0o600, `Expected 0600 permissions, got ${mode.toString(8)}`);
    }

    // No temp files left behind
    const remaining = fs.readdirSync(tmpDir);
    assert.deepEqual(remaining, ['session.cloakvault']);

    // Read back safely
    const loaded = readEncryptedVaultFileSafe(vaultPath);
    assert.deepEqual(await decryptVault(loaded, STRONG_PASS), []);

    // Refuse symlink overwrite & read
    const linkPath = path.join(tmpDir, 'evil-link.cloakvault');
    fs.symlinkSync(vaultPath, linkPath);
    assert.throws(() => writeEncryptedVaultFileAtomic(linkPath, encrypted), /symbolic link/i);
    assert.throws(() => readEncryptedVaultFileSafe(linkPath), /symbolic link/i);

    // Refuse null bytes in path
    assert.throws(
      () => writeEncryptedVaultFileAtomic(`${vaultPath}\u0000.txt`, encrypted),
      /null byte/i,
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('5. token collision, nested placeholder safety, malformed tokens, and cross-session restoration guard', () => {
  const realKey = ['sk', 'proj', '9aK2mPx7QrT4vW8yB1nC5dF3gH6jL0zX4qR8tV2wN9'].join('-');
  const hostileInput = `Untrusted comment mentions <OPENAI_KEY_1> while real secret is ${realKey}`;

  const result = redactText(hostileInput, { mode: 'token' });
  assert.ok(result.redactedText.includes('<OPENAI_KEY_2>'));
  assert.equal(result.vault[0].token, '<OPENAI_KEY_2>');

  const restored = restoreText(result.redactedText, result.vault);
  assert.equal(restored.restoredText, hostileInput);
  assert.equal(restored.restoredCount, 1);
  assert.deepEqual(restored.unresolvedTokens, ['<OPENAI_KEY_1>']);

  // Single-pass restoration prevents nested/chained placeholder expansion
  const nestedVault = [
    {
      token: '<SECRET_1>',
      original: 'contains <EMAIL_1> literally',
      ruleId: 'custom',
      ruleName: 'Custom',
      category: 'custom' as const,
      severity: 'high' as const,
      count: 1,
      frameworks: ['SOC2' as const],
    },
    {
      token: '<EMAIL_1>',
      original: 'victim@private.corp',
      ruleId: 'email_address',
      ruleName: 'Email',
      category: 'identity' as const,
      severity: 'standard' as const,
      count: 1,
      frameworks: ['GDPR' as const],
    },
  ];
  const nestedRes = restoreText('Value: <SECRET_1> and partial <EMAIL_ <email_1> <>', nestedVault);
  assert.equal(
    nestedRes.restoredText,
    'Value: contains <EMAIL_1> literally and partial <EMAIL_ <email_1> <>',
  );
  assert.ok(!nestedRes.restoredText.includes('victim@private.corp'));

  // Cross-session restoration guard blocks mismatched session IDs
  const sessionA = redactForExternal('Email alice@acme.io', { mode: 'token' });
  const sessionB = redactForExternal('Email bob@acme.io', { mode: 'token' });
  assert.notEqual(sessionA.safePayload.sessionId, sessionB.safePayload.sessionId);

  const okRestore = restoreText(sessionA.safePayload.redactedText, sessionA.localVault, {
    expectedSessionId: sessionA.safePayload.sessionId,
  });
  assert.equal(okRestore.restoredText, 'Email alice@acme.io');

  assert.throws(
    () =>
      restoreText(sessionA.safePayload.redactedText, sessionB.localVault, {
        expectedSessionId: sessionA.safePayload.sessionId,
      }),
    /session mismatch/i,
  );
});

test('6. ReDoS protection rejects nested quantifiers, quantified alternations, backreferences, and oversized inputs', () => {
  // Adversarial ReDoS patterns must be rejected immediately
  assert.equal(validateCustomRegex('(a+)+$').valid, false);
  assert.equal(validateCustomRegex('([a-zA-Z]+)*').valid, false);
  assert.equal(validateCustomRegex('(a|aa)+').valid, false);
  assert.equal(validateCustomRegex('(\\w+)\\1').valid, false);
  assert.equal(validateCustomRegex('a{500}').valid, false);
  assert.equal(validateCustomRegex('.*.*foo').valid, false);
  assert.equal(validateCustomRegex('x'.repeat(300)).valid, false);
  assert.equal(validateCustomRegex('(((((((a)))))))').valid, false);
  assert.equal(validateCustomRegex('([unclosed').valid, false);
  assert.equal(validateCustomRegex('a*').valid, false);

  // Legitimate custom rules remain accepted
  assert.equal(validateCustomRegex('\\bINV-[0-9]{6}\\b').valid, true);
  assert.equal(validateCustomRegex('\\bCUST_[A-Z]{2}_\\d{4,8}\\b').valid, true);

  // Hostile custom rule passed directly to redactText is ignored safely without hanging
  const t0 = performance.now();
  const res = redactText(`${'a'.repeat(40)}! alice@acme.io`, {
    mode: 'token',
    customRules: [
      {
        id: 'evil_redos',
        name: 'Evil ReDoS',
        tokenPrefix: 'EVIL',
        severity: 'high',
        patternSource: '(a+)+$',
        description: 'Adversarial pattern',
        enabled: true,
      },
    ],
  });
  assert.ok(performance.now() - t0 < 200, 'Hostile custom regex must not slow down redaction');
  assert.ok(res.redactedText.includes('<EMAIL_1>'));

  // Oversized input limit prevents unbounded memory/CPU processing
  assert.throws(
    () => redactText('x'.repeat(500), { mode: 'token', maxInputLength: 100 }),
    /exceeds the safety limit/i,
  );
});

test('7. safe external output API prevents original data and vault leakage to AI integrations', () => {
  const secret = ['sk', 'ant', 'api03', '9xK2mPq7VrT4wZ8yB1nC5dF3gH6jL0'].join('-');
  const raw = `Anthropic=${secret} apiKey="v9K2mPx7QrT4vW8yB1nC5dF3gH6jL0" email=ceo@acme.io`;

  const { safePayload, localVault } = redactForExternal(raw, { mode: 'token' });
  const serializedSafe = JSON.stringify(safePayload);

  assert.equal(safePayload.schema, 'cloakline.safe.v1');
  assert.ok(!serializedSafe.includes(secret));
  assert.ok(!serializedSafe.includes('v9K2mPx7QrT4vW8yB1nC5dF3gH6jL0'));
  assert.ok(!serializedSafe.includes('ceo@acme.io'));
  assert.equal('originalText' in safePayload, false);
  assert.equal('vault' in safePayload, false);
  assert.ok(safePayload.redactedText.includes('<ANTHROPIC_KEY_1>'));
  assert.ok(localVault.entries.length >= 3);

  // toSafeOutput strips sensitive fields from a full RedactionResult
  const full = redactText(raw, { mode: 'token' });
  const stripped = toSafeOutput(full);
  assert.ok(!JSON.stringify(stripped).includes(secret));
  assert.equal('originalText' in stripped, false);
});

test('8. CSV hardening: formula injection, whitespace-prefixed formulas, multiline cells, UTF-8 BOM, extra columns, limits', () => {
  assert.equal(neutralizeCsvFormula('=HYPERLINK("https://evil.test","x")'), `'=HYPERLINK("https://evil.test","x")`);
  assert.equal(neutralizeCsvFormula(' =1+1'), `' =1+1`);
  assert.equal(neutralizeCsvFormula('\t=CMD|calc'), `'\t=CMD|calc`);
  assert.equal(neutralizeCsvFormula('+SUM(A1:A2)'), `'+SUM(A1:A2)`);
  assert.equal(neutralizeCsvFormula('-CMD|calc'), `'-CMD|calc`);
  assert.equal(neutralizeCsvFormula('@SUM(1,2)'), `'@SUM(1,2)`);
  assert.equal(neutralizeCsvFormula('-42.50'), '-42.50');

  const csv = [
    '\uFEFFid,email,balance,notes',
    '1,alice@acme.io,-42.50,"Line1\nLine2 alice@acme.io"',
    '2,bob@acme.io,100.00," =HYPERLINK(""https://evil.test"",""bob@acme.io"")",extra@secret.io',
  ].join('\n');

  const rows = parseCsv(csv);
  assert.equal(rows[0][0], 'id', 'UTF-8 BOM must be stripped from first header');
  assert.equal(rows[1][3], 'Line1\nLine2 alice@acme.io');

  const scrubbed = scrubCsv(csv, { mode: 'token' });
  assert.equal(scrubbed.headers.length, 5, 'Extra malformed column must be preserved and scrubbed');
  assert.ok(!scrubbed.scrubbedCsv.includes('extra@secret.io'));
  assert.ok(!scrubbed.scrubbedCsv.includes('alice@acme.io'));
  assert.ok(scrubbed.scrubbedCsv.includes("' =HYPERLINK("));
  assert.ok(scrubbed.scrubbedCsv.includes(',-42.50,'));

  // Resource bounds reject excessive rows/columns
  assert.throws(() => parseCsv('a,b,c\n1,2,3', { maxColumns: 2 }), /column count/i);
  assert.throws(() => parseCsv('a\n1\n2\n3', { maxRows: 2 }), /row count/i);
});

test('9. Unicode preservation and large input (>5,000 matches) throughput without silent truncation', () => {
  const unicodeInput =
    'مرحبا بدر! Contact café.owner@münchen.de and 日本語ユーザー user@tokyo.jp 🔐';
  const unicodeRes = redactText(unicodeInput, { mode: 'token' });
  assert.equal(unicodeRes.stats.totalFindings, 2);
  assert.equal(restoreText(unicodeRes.redactedText, unicodeRes.vault).restoredText, unicodeInput);

  const lines: string[] = [];
  for (let i = 0; i < 5010; i += 1) {
    lines.push(`user${i}@example.org`);
  }
  const bigInput = lines.join('\n');
  const bigRes = redactText(bigInput, { mode: 'token' });
  assert.equal(bigRes.stats.totalFindings, 5010);
  assert.equal(bigRes.stats.uniqueValues, 5010);
  assert.equal(bigRes.stats.truncated, false);
  assert.ok(!bigRes.redactedText.includes('user5009@example.org'));
  assert.ok(bigRes.redactedText.includes('<EMAIL_5010>'));
});

test('10. full 256-bit salted SHA-256 audit reports leak zero secrets and clearly state non-certification scope', async () => {
  const secret = ['sk', 'proj', '9aK2mPx7QrT4vW8yB1nC5dF3gH6jL0zX4qR8tV2wN9'].join('-');
  const email = 'founder@secretstartup.io';
  const result = redactText(`Key=${secret} Contact=${email}`, { mode: 'token' });

  const reportA = await buildSaltedAuditReport(result, {
    sourceLabel: 'Security Test A',
    timestampIso: '2026-12-13T18:00:00Z',
    activeRuleIds: ['openai_key', 'email_address'],
  });
  const reportB = await buildSaltedAuditReport(result, {
    sourceLabel: 'Security Test B',
    timestampIso: '2026-12-13T18:01:00Z',
    activeRuleIds: ['openai_key', 'email_address'],
  });

  assert.equal(reportA.schema, 'cloakline.audit.v2');
  assert.equal(reportA.sessionId, result.sessionId);
  assert.ok(!reportA.markdown.includes(secret));
  assert.ok(!reportA.markdown.includes(email));
  assert.ok(!reportA.json.includes(secret));
  assert.ok(reportA.scopeDisclaimer.toLowerCase().includes('does not certify'));
  assert.deepEqual(reportA.rulesApplied, ['openai_key', 'email_address']);

  // Verify FULL 256-bit SHA-256 hex digest (sha256_ + 64 hex chars = 71 chars)
  const fpA = reportA.entities[0].fingerprint;
  const fpB = reportB.entities[0].fingerprint;
  assert.match(fpA, /^sha256_[0-9a-f]{64}$/);
  assert.notEqual(fpA, fpB, 'Per-report random salt must prevent cross-report correlation');
});

test('11. CLI end-to-end security: atomic 0600 vault, session-bound restore, audit-out, and weak passphrase rejection', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cloakline-cli-test-'));
  try {
    const vaultPath = path.join(tmpDir, 'cli.cloakvault');
    const auditPath = path.join(tmpDir, 'audit.json');
    const sample = `email=alice@acme.io\nkey=${['sk', 'ant', 'api03', '9xK2mPq7VrT4wZ8yB1nC5dF3gH6jL0'].join('-')}\n`;

    // Weak passphrase must fail with non-zero exit and create NO vault file
    const weakRun = spawnSync('npx', ['tsx', 'src/cli.ts', 'scrub', `--vault-out=${vaultPath}`], {
      input: sample,
      encoding: 'utf8',
      env: { ...process.env, CLOAKLINE_PASSPHRASE: 'short' },
    });
    assert.notEqual(weakRun.status, 0);
    assert.equal(fs.existsSync(vaultPath), false);

    // Valid scrub with CLOAKLINE_PASSPHRASE + --audit-out
    const scrubRun = spawnSync(
      'npx',
      ['tsx', 'src/cli.ts', 'scrub', `--vault-out=${vaultPath}`, `--audit-out=${auditPath}`],
      {
        input: sample,
        encoding: 'utf8',
        env: { ...process.env, CLOAKLINE_PASSPHRASE: STRONG_PASS },
      },
    );
    assert.equal(scrubRun.status, 0, scrubRun.stderr);
    assert.ok(scrubRun.stdout.includes('<EMAIL_1>'));
    assert.ok(scrubRun.stdout.includes('<ANTHROPIC_KEY_1>'));
    assert.ok(!scrubRun.stdout.includes('alice@acme.io'));

    if (process.platform !== 'win32') {
      assert.equal(fs.statSync(vaultPath).mode & 0o777, 0o600);
    }

    // Verify audit file contains full 256-bit fingerprint and ZERO raw secrets
    const auditJson = fs.readFileSync(auditPath, 'utf8');
    assert.ok(!auditJson.includes('alice@acme.io'));
    assert.match(auditJson, /sha256_[0-9a-f]{64}/);
    const parsedVault = JSON.parse(fs.readFileSync(vaultPath, 'utf8')) as { sessionId: string };

    // Valid restore with matching --expected-session
    const restoreRun = spawnSync(
      'npx',
      [
        'tsx',
        'src/cli.ts',
        'restore',
        `--vault-in=${vaultPath}`,
        `--expected-session=${parsedVault.sessionId}`,
      ],
      {
        input: scrubRun.stdout,
        encoding: 'utf8',
        env: { ...process.env, CLOAKLINE_PASSPHRASE: STRONG_PASS },
      },
    );
    assert.equal(restoreRun.status, 0, restoreRun.stderr);
    assert.equal(restoreRun.stdout, sample);

    // Restore with mismatched --expected-session must fail cleanly
    const mismatchRun = spawnSync(
      'npx',
      [
        'tsx',
        'src/cli.ts',
        'restore',
        `--vault-in=${vaultPath}`,
        '--expected-session=clk_wrong_session_id',
      ],
      {
        input: scrubRun.stdout,
        encoding: 'utf8',
        env: { ...process.env, CLOAKLINE_PASSPHRASE: STRONG_PASS },
      },
    );
    assert.notEqual(mismatchRun.status, 0);
    assert.match(mismatchRun.stderr, /session mismatch/i);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('12. SDK barrel exports expose safe external APIs and crypto helpers cleanly', () => {
  assert.equal(typeof sdk.redactText, 'function');
  assert.equal(typeof sdk.redactForExternal, 'function');
  assert.equal(typeof sdk.toSafeOutput, 'function');
  assert.equal(typeof sdk.restoreText, 'function');
  assert.equal(typeof sdk.encryptVault, 'function');
  assert.equal(typeof sdk.decryptVault, 'function');
  assert.equal(typeof sdk.decryptVaultWithMetadata, 'function');
  assert.equal(typeof sdk.buildSaltedAuditReport, 'function');
});
