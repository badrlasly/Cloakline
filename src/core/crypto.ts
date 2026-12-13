/**
 * Cloakline Zero-Dependency Cryptography Helpers (Web Crypto API)
 * Works natively in modern Browsers, Node.js 20+, Deno, and Edge runtimes.
 *
 * Security design:
 * - AES-256-GCM authenticated encryption for local mapping vaults at rest
 * - PBKDF2-HMAC-SHA256 key derivation (600,000 iterations per OWASP 2023+ guidance;
 *   chosen over Argon2id/scrypt to preserve zero-dependency Web Crypto portability
 *   across Browser, Node.js, Deno, and Edge without native binaries or WASM)
 * - Strict KDF & cipher parameter bounds on decryption to prevent downgrade and CPU DoS
 * - Additional Authenticated Data (AAD) binding envelope metadata in v2 vaults
 * - Full 256-bit (64 hex chars) per-report randomly salted SHA-256 audit fingerprints
 */

import type { VaultEntry } from './cloakline';

export const MIN_PASSPHRASE_LENGTH = 12;
export const DEFAULT_PBKDF2_ITERATIONS = 600_000;
export const MIN_PBKDF2_ITERATIONS = 100_000;
export const MAX_PBKDF2_ITERATIONS = 2_000_000;

export interface EncryptedVaultEnvelope {
  schema: 'cloakline.vault.enc.v2' | 'cloakline.vault.enc.v1';
  sessionId?: string;
  createdAt: string;
  kdf: {
    algorithm: 'PBKDF2';
    hash: 'SHA-256';
    iterations: number;
    salt: string;
  };
  cipher: {
    algorithm: 'AES-GCM';
    keyLength: 256;
    iv: string;
  };
  ciphertext: string;
  entryCount: number;
}

export interface DecryptedVaultResult {
  entries: VaultEntry[];
  sessionId?: string;
  schema: 'cloakline.vault.enc.v2' | 'cloakline.vault.enc.v1';
  createdAt: string;
  iterations: number;
}

function getWebCrypto(): Crypto {
  if (typeof globalThis.crypto !== 'undefined' && globalThis.crypto.subtle) {
    return globalThis.crypto;
  }
  throw new Error('Web Crypto API (crypto.subtle) is unavailable in this runtime.');
}

function bytesToBase64(bytes: Uint8Array): string {
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(bytes).toString('base64');
  }
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

const STRICT_BASE64_RE = /^[A-Za-z0-9+/]+={0,2}$/;

function base64ToBytes(b64: string, label: string): Uint8Array {
  if (typeof b64 !== 'string' || b64.length === 0 || b64.length % 4 !== 0 || !STRICT_BASE64_RE.test(b64)) {
    throw new Error(`Malformed base64 encoding in vault ${label}.`);
  }
  if (typeof Buffer !== 'undefined') {
    return new Uint8Array(Buffer.from(b64, 'base64'));
  }
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

function bytesToHex(bytes: Uint8Array): string {
  let hex = '';
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

function zeroBuffer(buf: Uint8Array | null | undefined): void {
  if (buf && buf.byteLength > 0) {
    buf.fill(0);
  }
}

/**
 * Validates passphrase strength without ever echoing the passphrase in error messages.
 */
export function validateVaultPassphrase(passphrase: string): { valid: boolean; error?: string } {
  if (typeof passphrase !== 'string' || passphrase.trim().length < MIN_PASSPHRASE_LENGTH) {
    return {
      valid: false,
      error: `Passphrase must be at least ${MIN_PASSPHRASE_LENGTH} non-whitespace characters.`,
    };
  }
  const uniqueChars = new Set(passphrase).size;
  if (uniqueChars < 4) {
    return {
      valid: false,
      error: 'Passphrase is too weak; include at least 4 distinct characters.',
    };
  }
  return { valid: true };
}

/**
 * Generates a cryptographically strong random salt encoded as lowercase hex.
 */
export function generateRandomSaltHex(byteLength = 32): string {
  if (!Number.isInteger(byteLength) || byteLength < 16 || byteLength > 128) {
    throw new Error('Salt byte length must be an integer between 16 and 128 bytes.');
  }
  const cryptoApi = getWebCrypto();
  const bytes = new Uint8Array(byteLength);
  cryptoApi.getRandomValues(bytes);
  return bytesToHex(bytes);
}

/**
 * Generates a cryptographically strong 128-bit session identifier.
 */
export function generateSessionId(): string {
  return `clk_${generateRandomSaltHex(16)}`;
}

/**
 * Computes a full 256-bit (64 hex characters) per-report randomly salted SHA-256 fingerprint.
 */
export async function sha256SaltedFingerprint(
  value: string,
  saltHex: string,
): Promise<string> {
  if (typeof saltHex !== 'string' || !/^[0-9a-f]{32,}$/i.test(saltHex)) {
    throw new Error('Audit fingerprint requires a hexadecimal salt of at least 128 bits (32 hex chars).');
  }
  const cryptoApi = getWebCrypto();
  const encoder = new TextEncoder();
  const payload = encoder.encode(`${saltHex}\u0000${value}`);
  try {
    const digest = await cryptoApi.subtle.digest('SHA-256', payload);
    return `sha256_${bytesToHex(new Uint8Array(digest))}`;
  } finally {
    zeroBuffer(payload);
  }
}

async function deriveAesKey(
  passphrase: string,
  salt: Uint8Array,
  iterations: number,
  usage: KeyUsage[],
): Promise<CryptoKey> {
  const cryptoApi = getWebCrypto();
  const passphraseBytes = new TextEncoder().encode(passphrase);
  try {
    const baseKey = await cryptoApi.subtle.importKey(
      'raw',
      passphraseBytes as BufferSource,
      'PBKDF2',
      false,
      ['deriveKey'],
    );

    return await cryptoApi.subtle.deriveKey(
      {
        name: 'PBKDF2',
        salt: salt as BufferSource,
        iterations,
        hash: 'SHA-256',
      },
      baseKey,
      {
        name: 'AES-GCM',
        length: 256,
      },
      false,
      usage,
    );
  } finally {
    zeroBuffer(passphraseBytes);
  }
}

function buildV2AdditionalData(meta: {
  schema: string;
  sessionId: string;
  iterations: number;
}): Uint8Array {
  return new TextEncoder().encode(
    `${meta.schema}|PBKDF2|SHA-256|${meta.iterations}|AES-GCM|256|${meta.sessionId}`,
  );
}

function isValidVaultEntry(candidate: unknown): candidate is VaultEntry {
  if (!candidate || typeof candidate !== 'object' || Array.isArray(candidate)) {
    return false;
  }
  const rec = candidate as Record<string, unknown>;
  return (
    typeof rec.token === 'string' &&
    /^<[A-Z0-9_]+_\d+>$/.test(rec.token) &&
    typeof rec.original === 'string' &&
    typeof rec.ruleId === 'string' &&
    typeof rec.ruleName === 'string' &&
    typeof rec.category === 'string' &&
    typeof rec.severity === 'string' &&
    typeof rec.count === 'number' &&
    Number.isInteger(rec.count) &&
    rec.count >= 1 &&
    Array.isArray(rec.frameworks)
  );
}

/**
 * Encrypts a local mapping vault at rest with AES-256-GCM + PBKDF2-HMAC-SHA256 (600,000 iterations).
 */
export async function encryptVault(
  vault: VaultEntry[],
  passphrase: string,
  options?: { sessionId?: string; iterations?: number },
): Promise<EncryptedVaultEnvelope> {
  const check = validateVaultPassphrase(passphrase);
  if (!check.valid) {
    throw new Error(check.error ?? 'Invalid vault passphrase.');
  }
  if (!Array.isArray(vault)) {
    throw new Error('Vault entries must be an array.');
  }

  const iterations = options?.iterations ?? DEFAULT_PBKDF2_ITERATIONS;
  if (
    !Number.isInteger(iterations) ||
    iterations < MIN_PBKDF2_ITERATIONS ||
    iterations > MAX_PBKDF2_ITERATIONS
  ) {
    throw new Error(
      `PBKDF2 iterations must be an integer between ${MIN_PBKDF2_ITERATIONS.toLocaleString()} and ${MAX_PBKDF2_ITERATIONS.toLocaleString()}.`,
    );
  }

  const cryptoApi = getWebCrypto();
  const salt = new Uint8Array(16);
  const iv = new Uint8Array(12);
  cryptoApi.getRandomValues(salt);
  cryptoApi.getRandomValues(iv);

  const sessionId = options?.sessionId ?? generateSessionId();
  const schema = 'cloakline.vault.enc.v2' as const;
  const aad = buildV2AdditionalData({ schema, sessionId, iterations });
  const plaintext = new TextEncoder().encode(JSON.stringify({ sessionId, entries: vault }));

  try {
    const key = await deriveAesKey(passphrase, salt, iterations, ['encrypt']);
    const encrypted = await cryptoApi.subtle.encrypt(
      {
        name: 'AES-GCM',
        iv: iv as BufferSource,
        additionalData: aad as BufferSource,
        tagLength: 128,
      },
      key,
      plaintext as BufferSource,
    );

    return {
      schema,
      sessionId,
      createdAt: new Date().toISOString(),
      kdf: {
        algorithm: 'PBKDF2',
        hash: 'SHA-256',
        iterations,
        salt: bytesToBase64(salt),
      },
      cipher: {
        algorithm: 'AES-GCM',
        keyLength: 256,
        iv: bytesToBase64(iv),
      },
      ciphertext: bytesToBase64(new Uint8Array(encrypted)),
      entryCount: vault.length,
    };
  } finally {
    zeroBuffer(plaintext);
    zeroBuffer(aad);
  }
}

/**
 * Validates envelope integrity, enforces KDF bounds, and decrypts an encrypted Cloakline vault,
 * returning both vault entries and authenticated session metadata.
 */
export async function decryptVaultWithMetadata(
  envelope: unknown,
  passphrase: string,
): Promise<DecryptedVaultResult> {
  if (typeof passphrase !== 'string' || passphrase.length === 0) {
    throw new Error('Passphrase is required to decrypt the vault.');
  }
  if (!envelope || typeof envelope !== 'object' || Array.isArray(envelope)) {
    throw new Error('Invalid encrypted vault payload.');
  }

  const env = envelope as Partial<EncryptedVaultEnvelope>;
  if (env.schema !== 'cloakline.vault.enc.v2' && env.schema !== 'cloakline.vault.enc.v1') {
    throw new Error('Unsupported or malformed encrypted vault schema.');
  }

  if (
    !env.kdf ||
    env.kdf.algorithm !== 'PBKDF2' ||
    env.kdf.hash !== 'SHA-256' ||
    typeof env.kdf.iterations !== 'number' ||
    !Number.isInteger(env.kdf.iterations)
  ) {
    throw new Error('Unsupported or malformed vault KDF configuration.');
  }

  if (
    env.kdf.iterations < MIN_PBKDF2_ITERATIONS ||
    env.kdf.iterations > MAX_PBKDF2_ITERATIONS
  ) {
    throw new Error(
      `Vault KDF iterations (${env.kdf.iterations}) are outside safe bounds (${MIN_PBKDF2_ITERATIONS.toLocaleString()}–${MAX_PBKDF2_ITERATIONS.toLocaleString()}).`,
    );
  }

  if (
    !env.cipher ||
    env.cipher.algorithm !== 'AES-GCM' ||
    env.cipher.keyLength !== 256 ||
    typeof env.cipher.iv !== 'string' ||
    typeof env.ciphertext !== 'string'
  ) {
    throw new Error('Unsupported or malformed vault cipher configuration.');
  }

  const salt = base64ToBytes(env.kdf.salt, 'salt');
  const iv = base64ToBytes(env.cipher.iv, 'iv');
  const ciphertext = base64ToBytes(env.ciphertext, 'ciphertext');

  if (salt.byteLength !== 16) {
    throw new Error('Invalid vault salt length; expected 16 bytes.');
  }
  if (iv.byteLength !== 12) {
    throw new Error('Invalid AES-GCM IV length; expected 12 bytes.');
  }
  if (ciphertext.byteLength < 17) {
    throw new Error('Encrypted vault ciphertext is truncated or corrupted.');
  }

  const cryptoApi = getWebCrypto();
  const key = await deriveAesKey(passphrase, salt, env.kdf.iterations, ['decrypt']);

  const aad =
    env.schema === 'cloakline.vault.enc.v2'
      ? buildV2AdditionalData({
          schema: env.schema,
          sessionId: typeof env.sessionId === 'string' ? env.sessionId : '',
          iterations: env.kdf.iterations,
        })
      : undefined;

  let decryptedBytes: Uint8Array | null = null;
  try {
    let decryptedBuf: ArrayBuffer;
    try {
      decryptedBuf = await cryptoApi.subtle.decrypt(
        aad
          ? {
              name: 'AES-GCM',
              iv: iv as BufferSource,
              additionalData: aad as BufferSource,
              tagLength: 128,
            }
          : {
              name: 'AES-GCM',
              iv: iv as BufferSource,
              tagLength: 128,
            },
        key,
        ciphertext as BufferSource,
      );
    } catch {
      throw new Error(
        'Decryption failed. Check your passphrase or verify the vault file was not tampered with.',
      );
    }

    decryptedBytes = new Uint8Array(decryptedBuf);
    const parsed = JSON.parse(new TextDecoder().decode(decryptedBytes)) as {
      sessionId?: unknown;
      entries?: unknown;
    };

    if (!parsed || typeof parsed !== 'object' || !Array.isArray(parsed.entries)) {
      throw new Error('Decrypted vault payload is missing valid entries.');
    }

    const validatedEntries: VaultEntry[] = [];
    for (const item of parsed.entries) {
      if (!isValidVaultEntry(item)) {
        throw new Error('Decrypted vault contains malformed token mapping entries.');
      }
      validatedEntries.push(item);
    }

    const authenticatedSessionId =
      typeof parsed.sessionId === 'string'
        ? parsed.sessionId
        : typeof env.sessionId === 'string'
          ? env.sessionId
          : undefined;

    return {
      entries: validatedEntries,
      sessionId: authenticatedSessionId,
      schema: env.schema,
      createdAt: typeof env.createdAt === 'string' ? env.createdAt : '',
      iterations: env.kdf.iterations,
    };
  } finally {
    zeroBuffer(decryptedBytes);
    zeroBuffer(aad);
  }
}

/**
 * Validates and decrypts an AES-256-GCM Cloakline encrypted vault file.
 */
export async function decryptVault(
  envelope: unknown,
  passphrase: string,
): Promise<VaultEntry[]> {
  const result = await decryptVaultWithMetadata(envelope, passphrase);
  return result.entries;
}
