#!/usr/bin/env node
/**
 * Cloakline CLI — Local stdin/stdout PII & secret scrubber.
 * Usage:
 *   cat prod.log | npx tsx src/cli.ts scrub
 *   cat prod.log | npx tsx src/cli.ts scrub --mode=mask
 *   cat customers.csv | npx tsx src/cli.ts scrub-csv
 */

import fs from 'node:fs';
import { RedactionMode, redactText, scrubCsv } from './core/cloakline';

const args = process.argv.slice(2);
const command = args[0] ?? 'scrub';
const modeArg = args.find((a) => a.startsWith('--mode='))?.split('=')[1];
const mode: RedactionMode =
  modeArg === 'mask' || modeArg === 'block' ? modeArg : 'token';

if (command === '--help' || command === '-h') {
  process.stdout.write(
    [
      'Cloakline CLI — Zero-dependency local PII & secret scrubber',
      '',
      'Commands:',
      '  scrub [--mode=token|mask|block]   Scrub sensitive values from stdin to stdout',
      '  scrub-csv [--mode=token|mask|block] Scrub a CSV stream from stdin to stdout',
      '',
    ].join('\n'),
  );
  process.exit(0);
}

const input = fs.readFileSync(0, 'utf8');

if (command === 'scrub-csv') {
  const result = scrubCsv(input, { mode });
  process.stdout.write(`${result.scrubbedCsv}\n`);
  process.stderr.write(
    `[cloakline] scrubbed ${result.totalFindings} matches across ${result.totalCellsScrubbed} cells.\n`,
  );
} else {
  const result = redactText(input, { mode });
  process.stdout.write(result.redactedText);
  process.stderr.write(
    `[cloakline] scrubbed ${result.stats.totalFindings} matches (${result.stats.uniqueValues} unique tokens) in ${result.stats.processingMs}ms.\n`,
  );
}
