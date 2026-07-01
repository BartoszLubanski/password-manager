import { argon2id } from "hash-wasm";

/**
 * Derives the Master Key from the user's master password.
 * Email is used as the salt (must be unique per user).
 */
export async function deriveMasterKey(
  masterPassword: string,
  email: string
): Promise<string> {
  const salt = new TextEncoder().encode(email.toLowerCase());

  const hash = await argon2id({
    password: masterPassword,
    salt: salt,
    parallelism: 1,
    iterations: 3,
    memorySize: 65536, // 64 MB
    hashLength: 32,
    outputType: "hex",
  });

  return hash;
}

/**
 * Derives an Authentication Hash from the Master Key.
 * This is the only value sent to the server — NEVER the Master Key itself.
 * Uses the Master Key as the "password" and a different salt than
 * deriveMasterKey (email + ":auth" suffix), ensuring the result is
 * structurally distinct from the Master Key even though both use Argon2id.
 */
export async function deriveAuthHash(
  masterKey: string,
  email: string
): Promise<string> {
  const salt = new TextEncoder().encode(email.toLowerCase() + ":auth");

  const hash = await argon2id({
    password: masterKey,
    salt: salt,
    parallelism: 1,
    iterations: 3,
    memorySize: 65536,
    hashLength: 32,
    outputType: "hex",
  });

  return hash;
}

/**
 * Generates a random Symmetric Key (256-bit) used to encrypt
 * the actual vault entries (passwords, notes, etc.).
 * This key is independent of the master password — changing the
 * master password later will only re-encrypt this key, not every vault entry.
 */
export async function generateSymmetricKey(): Promise<CryptoKey> {
  return await window.crypto.subtle.generateKey(
    { name: "AES-GCM", length: 256 },
    true, // extractable - we need to export it to encrypt/store it
    ["encrypt", "decrypt"]
  );
}

/**
 * Encrypts the Symmetric Key using the Master Key.
 * Returns the ciphertext and IV (initialization vector), both as hex strings,
 * ready to be sent to the server and stored.
 */
export async function encryptSymmetricKey(
  symmetricKey: CryptoKey,
  masterKeyHex: string
): Promise<{ ciphertext: string; iv: string }> {
  // Master Key comes from Argon2id as a hex string — convert it into
  // a CryptoKey usable by the Web Crypto API for AES-GCM encryption.
  const masterKeyBytes = hexToBytes(masterKeyHex);
  const aesKey = await window.crypto.subtle.importKey(
    "raw",
    masterKeyBytes,
    { name: "AES-GCM" },
    false,
    ["encrypt"]
  );

  // Export the Symmetric Key to raw bytes so it can be encrypted.
  const rawSymmetricKey = await window.crypto.subtle.exportKey("raw", symmetricKey);

  // AES-GCM requires a random IV (initialization vector) for every encryption.
  const iv = window.crypto.getRandomValues(new Uint8Array(12));

  const ciphertextBuffer = await window.crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    aesKey,
    rawSymmetricKey
  );

  return {
    ciphertext: bytesToHex(new Uint8Array(ciphertextBuffer)),
    iv: bytesToHex(iv),
  };
}

/**
 * Decrypts the Symmetric Key using the Master Key.
 * Used during login, and here for testing that encryption round-trips correctly.
 */
export async function decryptSymmetricKey(
  ciphertextHex: string,
  ivHex: string,
  masterKeyHex: string
): Promise<CryptoKey> {
  const masterKeyBytes = hexToBytes(masterKeyHex);
  const aesKey = await window.crypto.subtle.importKey(
    "raw",
    masterKeyBytes,
    { name: "AES-GCM" },
    false,
    ["decrypt"]
  );

  const ciphertextBytes = hexToBytes(ciphertextHex);
  const iv = hexToBytes(ivHex);

  const decryptedBuffer = await window.crypto.subtle.decrypt(
    { name: "AES-GCM", iv },
    aesKey,
    ciphertextBytes
  );

  return await window.crypto.subtle.importKey(
    "raw",
    decryptedBuffer,
    { name: "AES-GCM" },
    true,
    ["encrypt", "decrypt"]
  );
}

// --- Helper functions for hex <-> bytes conversion ---

function hexToBytes(hex: string): Uint8Array<ArrayBuffer> {
  if (hex.length % 2 !== 0) {
    throw new Error(`Invalid hex string length: ${hex.length}`);
  }
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.substring(i * 2, i * 2 + 2), 16);
  }
  return bytes as unknown as Uint8Array<ArrayBuffer>;
}

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export interface VaultItemData {
  name: string;
  username: string;
  password: string;
  notes: string;
}

/**
 * Encrypts a vault item (name, username, password, notes) as a single
 * JSON blob, using the user's Symmetric Key. This follows the same
 * "encrypt the whole record" approach Bitwarden uses — the server never
 * sees even the service name or username, not just the password.
 */
export async function encryptVaultItem(
  data: VaultItemData,
  symmetricKey: CryptoKey
): Promise<{ ciphertext: string; iv: string }> {
  const json = JSON.stringify(data);
  const plaintextBytes = new TextEncoder().encode(json);

  const iv = window.crypto.getRandomValues(new Uint8Array(12));

  const ciphertextBuffer = await window.crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    symmetricKey,
    plaintextBytes
  );

  return {
    ciphertext: bytesToHex(new Uint8Array(ciphertextBuffer)),
    iv: bytesToHex(iv),
  };
}

/**
 * Decrypts a vault item back into its original fields.
 * Used when displaying the vault list and when loading an item for editing.
 */
export async function decryptVaultItem(
  ciphertextHex: string,
  ivHex: string,
  symmetricKey: CryptoKey
): Promise<VaultItemData> {
  const ciphertextBytes = hexToBytes(ciphertextHex);
  const iv = hexToBytes(ivHex);

  const decryptedBuffer = await window.crypto.subtle.decrypt(
    { name: "AES-GCM", iv },
    symmetricKey,
    ciphertextBytes
  );

  const json = new TextDecoder().decode(decryptedBuffer);
  return JSON.parse(json) as VaultItemData;
}