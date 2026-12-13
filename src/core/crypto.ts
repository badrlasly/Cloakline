/**
 * Cloakline Zero-Dependency Cryptography Helpers (Web Crypto API)
 * Works natively in modern Browsers, Node.js 20+, Deno, and Edge runtimes.
 *
 * - AES-256-GCM authenticated encryption for local mapping vaults at rest
 * - PBKDF2-SHA256 key derivation (310,000 iterations, random 128-bit salt)
 * - Per-report randomly salted SHA-256 fingerprints for zero-leak audit logs
 */

import type { VaultEntry } from './cloakline';

export interface EncryptedVaultEnvelope {
  schema: 'cloakline.vault.enc.v1';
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

const PBKDF2_ITERATIONS = 310_000;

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

function base64ToBytes(b64: string): Uint8Array {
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

/**
 * Generates a cryptographically strong random salt encoded as hex.
 */
export function generateRandomSaltHex(byteLength = 32): string {
  const cryptoApi = getWebCrypto();
  const bytes = new Uint8Array(byteLength);
  cryptoApi.getRandomValues(bytes);
  return bytesToHex(bytes);
}

/**
 * Computes a per-report randomly salted SHA-256 fingerprint (irreversible & non-correlatable).
 */
export async function sha256SaltedFingerprint(
  value: string,
  saltHex: string,
): Promise<string> {
  const cryptoApi = getWebCrypto();
  const encoder = new TextEncoder();
  const payload = encoder.encode(`${saltHex}::${value}`);
  const digest = await cryptoApi.subtle.digest('SHA-256', payload);
  // Output 128 bits (32 hex chars) of salted SHA-256
  return `sha256_${bytesToHex(new Uint8Array(digest)).slice(0, 32)}`;
}

async function deriveAesKey(
  passphrase: string,
  salt: Uint8Array,
  iterations: number,
  usage: KeyUsage[],
): Promise<CryptoKey> {
  const cryptoApi = getWebCrypto();
  const encoder = new TextEncoder();
  const baseKey = await cryptoApi.subtle.importKey(
    'raw',
    encoder.encode(passphrase),
    'PBKDF2',
    false,
    ['deriveKey'],
  );

  return cryptoApi.subtle.deriveKey(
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
}

/**
 * Encrypts a local mapping vault at rest with AES-256-GCM + PBKDF2-SHA256.
 */
export async function encryptVault(
  vault: VaultEntry[],
  passphrase: string,
): Promise<EncryptedVaultEnvelope> {
  if (!passphrase || passphrase.trim().length < 8) {
    throw new Error('Passphrase must be at least 8 characters to encrypt the local vault.');
  }

  const cryptoApi = getWebCrypto();
  const salt = new Uint8Array(16);
  const iv = new Uint8Array(12);
  cryptoApi.getRandomValues(salt);
  cryptoApi.getRandomValues(iv);

  const key = await deriveAesKey(passphrase, salt, PBKDF2_ITERATIONS, ['encrypt']);
  const plaintext = new TextEncoder().encode(JSON.stringify({ entries: vault }));
  const encrypted = await cryptoApi.subtle.encrypt(
    { name: 'AES-GCM', iv: iv as BufferSource },
    key,
    plaintext,
  );

  return {
    schema: 'cloakline.vault.enc.v1',
    createdAt: new Date().toISOString(),
    kdf: {
      algorithm: 'PBKDF2',
      hash: 'SHA-256',
      iterations: PBKDF2_ITERATIONS,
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
}

/**
 * Validates and decrypts an AES-256-GCM Cloakline encrypted vault file.
 */
export async function decryptVault(
  envelope: unknown,
  passphrase: string,
): Promise<VaultEntry[]> {
  if (!passphrase) {
    throw new Error('Passphrase is required to decrypt the vault.');
  }
  if (!envelope || typeof envelope !== 'object') {
    throw new Error('Invalid encrypted vault payload.');
  }
  const env = envelope as Partial<EncryptedVaultEnvelope>;
  if (
    env.schema !== 'cloakline.vault.enc.v1' ||
    !env.kdf?.salt ||
    !env.kdf?.iterations ||
    !env.cipher?.iv ||
    !env.ciphertext
  ) {
    throw new Error('Unsupported or malformed encrypted vault format.');
  }

  const cryptoApi = getWebCrypto();
  const salt = base64ToBytes(env.kdf.salt);
  const iv = base64ToBytes(env.cipher.iv);
  const ciphertext = base64ToBytes(env.ciphertext);

  const key = await deriveAesKey(passphrase, salt, env.kdf.iterations, ['decrypt']);
  let decryptedBuf: ArrayBuffer;
  try {
    decryptedBuf = await cryptoApi.subtle.decrypt(
      { name: 'AES-GCM', iv: iv as BufferSource },
      key,
      ciphertext as BufferSource,
    );
  } catch {
    throw new Error('Decryption failed. Check your passphrase or verify the vault file was not tampered with.');
  }

  const parsed = JSON.parse(new TextDecoder().decode(decryptedBuf)) as {
    entries?: VaultEntry[];
  };
  if (!Array.isArray(parsed.entries)) {
    throw new Error('Decrypted vault payload is missing valid entries.');
  }
  return parsed.entries;
}
