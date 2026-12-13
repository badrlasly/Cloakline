#!/usr/bin/env node
/**
 * Cloakline CLI — Local stdin/stdout PII & secret scrubber with hardened AES-256-GCM vault storage.
 *
 * Usage:
 *   cat prod.log | CLOAKLINE_PASSPHRASE="strong-passphrase-12+" npx tsx src/cli.ts scrub --vault-out=session.cloakvault
 *   cat ai-reply.txt | CLOAKLINE_PASSPHRASE="strong-passphrase-12+" npx tsx src/cli.ts restore --vault-in=session.cloakvault
 *   cat customers.csv | npx tsx src/cli.ts scrub-csv > customers.scrubbed.csv
 */

import fs from 'node:fs';
import path from 'node:path';
import {
  CustomRuleDefinition,
  RedactionMode,
  RedactionOptions,
  buildSaltedAuditReport,
  redactText,
  restoreText,
  scrubCsv,
} from './core/cloakline';
import {
  MIN_PASSPHRASE_LENGTH,
  decryptVaultWithMetadata,
  encryptVault,
  validateVaultPassphrase,
} from './core/crypto';
import {
  readEncryptedVaultFileSafe,
  readPassphraseFileSafe,
  writeEncryptedVaultFileAtomic,
} from './core/vaultFile';

interface PolicyConfigFile {
  schema?: string;
  entropyThreshold?: number;
  disabledRuleIds?: string[];
  allowlist?: string[];
  customRules?: CustomRuleDefinition[];
}

function getFlagValue(args: string[], flagName: string): string | undefined {
  const prefix = `${flagName}=`;
  const direct = args.find((a) => a.startsWith(prefix));
  if (direct) return direct.slice(prefix.length);
  const idx = args.indexOf(flagName);
  if (idx >= 0 && idx + 1 < args.length && !args[idx + 1].startsWith('--')) {
    return args[idx + 1];
  }
  return undefined;
}

function loadPolicyConfig(configPath: string): Partial<RedactionOptions> {
  if (configPath.includes('\u0000')) {
    throw new Error('Policy config path contains invalid null byte.');
  }
  const resolved = path.resolve(configPath);
  const stat = fs.statSync(resolved);
  if (!stat.isFile() || stat.size > 1_048_576) {
    throw new Error('Policy config must be a regular file under 1 MB.');
  }
  const raw = fs.readFileSync(resolved, 'utf8');
  const parsed = JSON.parse(raw) as PolicyConfigFile;
  return {
    entropyThreshold:
      typeof parsed.entropyThreshold === 'number' ? parsed.entropyThreshold : undefined,
    disabledRuleIds: Array.isArray(parsed.disabledRuleIds) ? parsed.disabledRuleIds : undefined,
    allowlist: Array.isArray(parsed.allowlist) ? parsed.allowlist : undefined,
    customRules: Array.isArray(parsed.customRules) ? parsed.customRules : undefined,
  };
}

function resolvePassphrase(args: string[]): string | undefined {
  const passphraseFile = getFlagValue(args, '--passphrase-file');
  if (passphraseFile) {
    const { passphrase, loosePermissionsWarning } = readPassphraseFileSafe(passphraseFile);
    if (loosePermissionsWarning) {
      process.stderr.write(
        '[cloakline] WARNING: passphrase file is readable by group/others; run chmod 600 on it.\n',
      );
    }
    return passphrase;
  }

  const cliPassphrase = getFlagValue(args, '--passphrase');
  if (cliPassphrase !== undefined) {
    process.stderr.write(
      '[cloakline] WARNING: passing --passphrase on the command line may expose it in shell history or process listings. Prefer CLOAKLINE_PASSPHRASE or --passphrase-file.\n',
    );
    return cliPassphrase;
  }

  return process.env.CLOAKLINE_PASSPHRASE;
}

function printHelp() {
  process.stdout.write(
    [
      'Cloakline CLI — Zero-dependency local PII & secret scrubber',
      '',
      'Commands:',
      '  scrub [options]      Scrub sensitive values from stdin to stdout',
      '  restore [options]    Restore tokens from stdin using an encrypted .cloakvault file',
      '  scrub-csv [options]  Scrub a CSV stream from stdin to stdout (with formula protection)',
      '',
      'Options:',
      '  --mode=token|mask|block      Redaction strategy (default: token)',
      '  --config=<path>              Load policy from cloakline.config.json',
      '  --vault-out=<path>           Atomically write AES-256-GCM encrypted vault (mode 0600)',
      '  --vault-in=<path>            Read AES-256-GCM encrypted vault for restore',
      '  --expected-session=<id>      Enforce strict session ID match during restore',
      '  --audit-out=<path>           Write zero-leak salted SHA-256 evidence record (.md or .json)',
      `  --passphrase-file=<path>     Read passphrase (>=${MIN_PASSPHRASE_LENGTH} chars) from a 0600 file`,
      '  --passphrase=<secret>        Passphrase argument (prefer CLOAKLINE_PASSPHRASE env var)',
      '  --no-neutralize-formulas     Disable CSV formula prefix neutralization (scrub-csv only)',
      '  -h, --help                   Show this help message',
      '',
    ].join('\n'),
  );
}

async function main() {
  const args = process.argv.slice(2);
  const command = args[0] ?? 'scrub';

  if (command === '--help' || command === '-h') {
    printHelp();
    process.exit(0);
  }

  const modeArg = getFlagValue(args, '--mode');
  const mode: RedactionMode =
    modeArg === 'mask' || modeArg === 'block' ? modeArg : 'token';
  const configPath = getFlagValue(args, '--config');
  const vaultOutPath = getFlagValue(args, '--vault-out');
  const vaultInPath = getFlagValue(args, '--vault-in');
  const expectedSessionId = getFlagValue(args, '--expected-session');
  const auditOutPath = getFlagValue(args, '--audit-out');
  const noNeutralizeFormulas = args.includes('--no-neutralize-formulas');

  const input = fs.readFileSync(0, 'utf8');

  if (command === 'restore') {
    if (!vaultInPath) {
      process.stderr.write(
        '[cloakline] error: restore requires --vault-in=<path-to-encrypted.cloakvault>.\n',
      );
      process.exit(1);
    }
    const passphrase = resolvePassphrase(args);
    if (!passphrase) {
      process.stderr.write(
        '[cloakline] error: provide a passphrase via CLOAKLINE_PASSPHRASE env var or --passphrase-file.\n',
      );
      process.exit(1);
    }

    const envelope = readEncryptedVaultFileSafe(vaultInPath);
    const decrypted = await decryptVaultWithMetadata(envelope, passphrase);
    const restored = restoreText(
      input,
      {
        schema: 'cloakline.session.vault.v1',
        sessionId: decrypted.sessionId ?? '',
        createdAt: decrypted.createdAt,
        entries: decrypted.entries,
      },
      expectedSessionId ? { expectedSessionId, strictSession: true } : undefined,
    );

    process.stdout.write(restored.restoredText);
    process.stderr.write(
      `[cloakline] restored ${restored.restoredCount} token occurrences (${restored.unresolvedTokens.length} unresolved)${
        decrypted.sessionId ? ` [session ${decrypted.sessionId}]` : ''
      }.\n`,
    );
    return;
  }

  let policyOverrides: Partial<RedactionOptions> = {};
  if (configPath) {
    policyOverrides = loadPolicyConfig(configPath);
  }

  if (command === 'scrub-csv') {
    const result = scrubCsv(input, {
      mode,
      ...policyOverrides,
      neutralizeFormulas: !noNeutralizeFormulas,
    });

    if (vaultOutPath) {
      const passphrase = resolvePassphrase(args);
      const check = validateVaultPassphrase(passphrase ?? '');
      if (!passphrase || !check.valid) {
        process.stderr.write(
          `[cloakline] error: plaintext vaults are disabled. ${
            check.error ?? `Provide a >=${MIN_PASSPHRASE_LENGTH} char passphrase via CLOAKLINE_PASSPHRASE or --passphrase-file.`
          }\n`,
        );
        process.exit(1);
      }
      const encrypted = await encryptVault(result.vault, passphrase, {
        sessionId: result.sessionId,
      });
      writeEncryptedVaultFileAtomic(vaultOutPath, encrypted);
      process.stderr.write(
        `[cloakline] encrypted vault atomically saved to ${vaultOutPath} (AES-256-GCM, mode 0600, ${result.vault.length} entries, session ${result.sessionId}).\n`,
      );
    }

    process.stdout.write(`${result.scrubbedCsv}\n`);
    process.stderr.write(
      `[cloakline] scrubbed ${result.totalFindings} matches across ${result.totalCellsScrubbed} cells.\n`,
    );
    return;
  }

  if (command !== 'scrub') {
    process.stderr.write(`[cloakline] error: unknown command "${command}". Run --help for usage.\n`);
    process.exit(1);
  }

  const result = redactText(input, {
    mode,
    ...policyOverrides,
  });

  if (vaultOutPath) {
    const passphrase = resolvePassphrase(args);
    const check = validateVaultPassphrase(passphrase ?? '');
    if (!passphrase || !check.valid) {
      process.stderr.write(
        `[cloakline] error: plaintext vaults are disabled. ${
          check.error ?? `Provide a >=${MIN_PASSPHRASE_LENGTH} char passphrase via CLOAKLINE_PASSPHRASE or --passphrase-file.`
        }\n`,
      );
      process.exit(1);
    }
    const encrypted = await encryptVault(result.vault, passphrase, {
      sessionId: result.sessionId,
    });
    writeEncryptedVaultFileAtomic(vaultOutPath, encrypted);
    process.stderr.write(
      `[cloakline] encrypted vault atomically saved to ${vaultOutPath} (AES-256-GCM, mode 0600, ${result.vault.length} entries, session ${result.sessionId}).\n`,
    );
  }

  if (auditOutPath) {
    if (auditOutPath.includes('\u0000')) {
      throw new Error('Audit output path contains invalid null byte.');
    }
    const report = await buildSaltedAuditReport(result, {
      sourceLabel: 'Cloakline CLI stdin',
      timestampIso: new Date().toISOString(),
    });
    const resolvedAudit = path.resolve(auditOutPath);
    const content = resolvedAudit.endsWith('.json') ? `${report.json}\n` : `${report.markdown}\n`;
    fs.writeFileSync(resolvedAudit, content, { encoding: 'utf8', mode: 0o600 });
    process.stderr.write(`[cloakline] zero-leak audit record saved to ${auditOutPath}.\n`);
  }

  process.stdout.write(result.redactedText);
  if (result.stats.truncated && result.stats.truncationWarning) {
    process.stderr.write(`[cloakline] WARNING: ${result.stats.truncationWarning}\n`);
  }
  process.stderr.write(
    `[cloakline] scrubbed ${result.stats.totalFindings} matches (${result.stats.uniqueValues} unique tokens, session ${result.sessionId}) in ${result.stats.processingMs}ms.\n`,
  );
}

main().catch((err) => {
  const message = err instanceof Error ? err.message : String(err);
  process.stderr.write(`[cloakline] error: ${message}\n`);
  process.exit(1);
});
