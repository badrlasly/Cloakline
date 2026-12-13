/**
 * Cloakline Node.js Vault File Storage Helpers
 * Provides atomic writes, restrictive 0600 POSIX permissions (for both new and existing files),
 * symlink-overwrite protection, and safe cleanup on write failures.
 */

import fs from 'node:fs';
import path from 'node:path';
import { EncryptedVaultEnvelope, generateRandomSaltHex } from './crypto';

const MAX_VAULT_FILE_BYTES = 10 * 1024 * 1024; // 10 MB

function isWindows(): boolean {
  return process.platform === 'win32';
}

export function normalizeVaultPath(filePath: string): string {
  if (typeof filePath !== 'string' || filePath.trim().length === 0) {
    throw new Error('Vault file path must be a non-empty string.');
  }
  if (filePath.includes('\u0000')) {
    throw new Error('Vault file path contains invalid null byte.');
  }
  return path.resolve(filePath);
}

/**
 * Atomically writes an AES-256-GCM encrypted vault envelope to disk with restrictive 0600 permissions.
 * - Rejects overwriting symbolic links or directories.
 * - Writes to an exclusive (wx, 0600) sibling temp file, fsyncs, and atomically renames.
 * - Enforces 0600 permissions even when replacing an existing file that previously had looser permissions.
 * - Cleans up temporary files cleanly if any error occurs.
 */
export function writeEncryptedVaultFileAtomic(
  targetPath: string,
  envelope: EncryptedVaultEnvelope,
): string {
  if (
    !envelope ||
    (envelope.schema !== 'cloakline.vault.enc.v2' && envelope.schema !== 'cloakline.vault.enc.v1')
  ) {
    throw new Error('Refusing to write non-encrypted or unsupported vault payload to disk.');
  }

  const resolved = normalizeVaultPath(targetPath);
  const dir = path.dirname(resolved);
  const base = path.basename(resolved);

  // Refuse overwriting symlinks or directories
  try {
    const existingStat = fs.lstatSync(resolved);
    if (existingStat.isSymbolicLink()) {
      throw new Error('Refusing to overwrite a symbolic link when saving an encrypted vault.');
    }
    if (existingStat.isDirectory()) {
      throw new Error('Vault target path points to a directory.');
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== 'ENOENT') {
      throw err;
    }
  }

  const uniqueSuffix = `${process.pid}.${generateRandomSaltHex(16).slice(0, 12)}`;
  const tmpPath = path.join(dir, `.${base}.${uniqueSuffix}.cloakvault.tmp`);
  const serialized = `${JSON.stringify(envelope, null, 2)}\n`;

  let fd: number | null = null;
  let renamed = false;
  try {
    // O_CREAT | O_EXCL | O_WRONLY prevents following an attacker-precreated temp symlink
    fd = fs.openSync(
      tmpPath,
      fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY,
      0o600,
    );
    fs.writeFileSync(fd, serialized, 'utf8');
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = null;

    if (!isWindows()) {
      fs.chmodSync(tmpPath, 0o600);
    }

    fs.renameSync(tmpPath, resolved);
    renamed = true;

    if (!isWindows()) {
      fs.chmodSync(resolved, 0o600);
    }

    return resolved;
  } finally {
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch {
        // Ignore close error during cleanup
      }
    }
    if (!renamed) {
      try {
        fs.unlinkSync(tmpPath);
      } catch {
        // Ignore unlink error if temp file was never created
      }
    }
  }
}

/**
 * Safely reads and parses an encrypted vault JSON file with size and type checks.
 */
export function readEncryptedVaultFileSafe(targetPath: string): unknown {
  const resolved = normalizeVaultPath(targetPath);
  const stat = fs.lstatSync(resolved);
  if (stat.isSymbolicLink()) {
    throw new Error('Refusing to read an encrypted vault through a symbolic link.');
  }
  if (!stat.isFile()) {
    throw new Error('Vault input path must reference a regular file.');
  }
  if (stat.size > MAX_VAULT_FILE_BYTES) {
    throw new Error(
      `Encrypted vault file exceeds maximum safe size (${MAX_VAULT_FILE_BYTES.toLocaleString()} bytes).`,
    );
  }
  const raw = fs.readFileSync(resolved, 'utf8');
  try {
    return JSON.parse(raw) as unknown;
  } catch {
    throw new Error('Encrypted vault file is not valid JSON.');
  }
}

/**
 * Reads a vault passphrase from a local file without echoing its contents in errors.
 * Returns a warning flag if Unix permissions allow group/world read access.
 */
export function readPassphraseFileSafe(filePath: string): {
  passphrase: string;
  loosePermissionsWarning: boolean;
} {
  const resolved = normalizeVaultPath(filePath);
  const stat = fs.lstatSync(resolved);
  if (stat.isSymbolicLink() || !stat.isFile()) {
    throw new Error('Passphrase file must be a regular, non-symlink file.');
  }
  if (stat.size > 4096) {
    throw new Error('Passphrase file exceeds maximum allowed size (4 KB).');
  }
  const loosePermissionsWarning = !isWindows() && (stat.mode & 0o077) !== 0;
  const raw = fs.readFileSync(resolved, 'utf8');
  const passphrase = raw.replace(/\r?\n$/, '');
  return { passphrase, loosePermissionsWarning };
}
