#!/usr/bin/env node
/**
 * Cloakline CLI — Local stdin/stdout PII & secret scrubber with AES-256-GCM encrypted vault support.
 *
 * Usage:
 *   cat prod.log | npx tsx src/cli.ts scrub
 *   cat prod.log | npx tsx src/cli.ts scrub --config=cloakline.config.json --vault-out=session.cloakvault
 *   cat ai-reply.txt | CLOAKLINE_PASSPHRASE="strong-passphrase" npx tsx src/cli.ts restore --vault-in=session.cloakvault
 *   cat customers.csv | npx tsx src/cli.ts scrub-csv
 */

import fs from 'node:fs';
import {
  CustomRuleDefinition,
  RedactionMode,
  RedactionOptions,
  redactText,
  restoreText,
  scrubCsv,
} from './core/cloakline';
import { decryptVault, encryptVault } from './core/crypto';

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
  const raw = fs.readFileSync(configPath, 'utf8');
  const parsed = JSON.parse(raw) as PolicyConfigFile;
  return {
    entropyThreshold:
      typeof parsed.entropyThreshold === 'number' ? parsed.entropyThreshold : undefined,
    disabledRuleIds: Array.isArray(parsed.disabledRuleIds) ? parsed.disabledRuleIds : undefined,
    allowlist: Array.isArray(parsed.allowlist) ? parsed.allowlist : undefined,
    customRules: Array.isArray(parsed.customRules) ? parsed.customRules : undefined,
  };
}

function printHelp() {
  process.stdout.write(
    [
      'Cloakline CLI — Zero-dependency local PII & secret scrubber',
      '',
      'Commands:',
      '  scrub [options]      Scrub sensitive values from stdin to stdout',
      '  restore [options]    Restore tokens from stdin using an encrypted .cloakvault file',
      '  scrub-csv [options]  Scrub a CSV stream from stdin to stdout (with CWE-1236 formula protection)',
      '',
      'Options:',
      '  --mode=token|mask|block      Redaction strategy (default: token)',
      '  --config=<path>              Load policy from cloakline.config.json',
      '  --vault-out=<path>           Write AES-256-GCM encrypted mapping vault (mode 0600)',
      '  --vault-in=<path>            Read AES-256-GCM encrypted mapping vault for restore',
      '  --passphrase=<secret>        Passphrase for vault encryption/decryption (or set CLOAKLINE_PASSPHRASE)',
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
  const passphrase = getFlagValue(args, '--passphrase') ?? process.env.CLOAKLINE_PASSPHRASE;
  const noNeutralizeFormulas = args.includes('--no-neutralize-formulas');

  const input = fs.readFileSync(0, 'utf8');

  if (command === 'restore') {
    if (!vaultInPath) {
      process.stderr.write(
        '[cloakline] error: restore requires --vault-in=<path-to-encrypted.cloakvault>.\n',
      );
      process.exit(1);
    }
    if (!passphrase) {
      process.stderr.write(
        '[cloakline] error: provide a passphrase via CLOAKLINE_PASSPHRASE env var or --passphrase.\n',
      );
      process.exit(1);
    }

    const rawVault = fs.readFileSync(vaultInPath, 'utf8');
    const envelope = JSON.parse(rawVault) as unknown;
    const vault = await decryptVault(envelope, passphrase);
    const restored = restoreText(input, vault);

    process.stdout.write(restored.restoredText);
    process.stderr.write(
      `[cloakline] restored ${restored.restoredCount} token occurrences (${restored.unresolvedTokens.length} unresolved).\n`,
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
      if (!passphrase || passphrase.trim().length < 8) {
        process.stderr.write(
          '[cloakline] error: plaintext vaults are disabled. Provide a >=8 char passphrase via CLOAKLINE_PASSPHRASE or --passphrase to save an encrypted .cloakvault.\n',
        );
        process.exit(1);
      }
      const encrypted = await encryptVault(result.vault, passphrase);
      fs.writeFileSync(vaultOutPath, `${JSON.stringify(encrypted, null, 2)}\n`, {
        encoding: 'utf8',
        mode: 0o600,
      });
      process.stderr.write(
        `[cloakline] encrypted vault saved to ${vaultOutPath} (AES-256-GCM, mode 0600, ${result.vault.length} entries).\n`,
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
    if (!passphrase || passphrase.trim().length < 8) {
      process.stderr.write(
        '[cloakline] error: plaintext vaults are disabled. Provide a >=8 char passphrase via CLOAKLINE_PASSPHRASE or --passphrase to save an encrypted .cloakvault.\n',
      );
      process.exit(1);
    }
    const encrypted = await encryptVault(result.vault, passphrase);
    fs.writeFileSync(vaultOutPath, `${JSON.stringify(encrypted, null, 2)}\n`, {
      encoding: 'utf8',
      mode: 0o600,
    });
    process.stderr.write(
      `[cloakline] encrypted vault saved to ${vaultOutPath} (AES-256-GCM, mode 0600, ${result.vault.length} entries).\n`,
    );
  }

  process.stdout.write(result.redactedText);
  if (result.stats.truncated && result.stats.truncationWarning) {
    process.stderr.write(`[cloakline] WARNING: ${result.stats.truncationWarning}\n`);
  }
  process.stderr.write(
    `[cloakline] scrubbed ${result.stats.totalFindings} matches (${result.stats.uniqueValues} unique tokens) in ${result.stats.processingMs}ms.\n`,
  );
}

main().catch((err) => {
  const message = err instanceof Error ? err.message : String(err);
  process.stderr.write(`[cloakline] error: ${message}\n`);
  process.exit(1);
});
