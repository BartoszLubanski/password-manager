import { describe, it, expect } from "vitest";
import {
  deriveMasterKey,
  deriveAuthHash,
  generateSymmetricKey,
  encryptSymmetricKey,
  decryptSymmetricKey,
  encryptVaultItem,
  decryptVaultItem,
} from "./crypto";

describe("deriveMasterKey", () => {
  it("is deterministic — same inputs produce the same output", async () => {
    const key1 = await deriveMasterKey("unit-test-password-123", "unittest@example.com");
    const key2 = await deriveMasterKey("unit-test-password-123", "unittest@example.com");

    expect(key1).toBe(key2);
  });

  it("produces different keys for different passwords", async () => {
    const key1 = await deriveMasterKey("password-one", "unittest@example.com");
    const key2 = await deriveMasterKey("password-two", "unittest@example.com");

    expect(key1).not.toBe(key2);
  });

  it("produces a 64-character hex string (32 bytes)", async () => {
    const key = await deriveMasterKey("unit-test-password-123", "unittest@example.com");

    expect(key).toHaveLength(64);
    expect(key).toMatch(/^[0-9a-f]+$/);
  });
});

describe("deriveAuthHash", () => {
  it("produces a different value than the Master Key it's derived from", async () => {
    const masterKey = await deriveMasterKey("unit-test-password-123", "unittest@example.com");
    const authHash = await deriveAuthHash(masterKey, "unittest@example.com");

    expect(authHash).not.toBe(masterKey);
  });

  it("is deterministic", async () => {
    const masterKey = await deriveMasterKey("unit-test-password-123", "unittest@example.com");
    const hash1 = await deriveAuthHash(masterKey, "unittest@example.com");
    const hash2 = await deriveAuthHash(masterKey, "unittest@example.com");

    expect(hash1).toBe(hash2);
  });
});

describe("Symmetric Key encryption round-trip", () => {
  it("decrypts back to the original key after encrypting", async () => {
    const masterKey = await deriveMasterKey("unit-test-password-123", "unittest@example.com");
    const symmetricKey = await generateSymmetricKey();

    const encrypted = await encryptSymmetricKey(symmetricKey, masterKey);
    const decryptedKey = await decryptSymmetricKey(encrypted.ciphertext, encrypted.iv, masterKey);

    const originalRaw = await window.crypto.subtle.exportKey("raw", symmetricKey);
    const decryptedRaw = await window.crypto.subtle.exportKey("raw", decryptedKey);

    expect(new Uint8Array(decryptedRaw)).toEqual(new Uint8Array(originalRaw));
  });

  it("produces a different IV on every encryption", async () => {
    const masterKey = await deriveMasterKey("unit-test-password-123", "unittest@example.com");
    const symmetricKey = await generateSymmetricKey();

    const encrypted1 = await encryptSymmetricKey(symmetricKey, masterKey);
    const encrypted2 = await encryptSymmetricKey(symmetricKey, masterKey);

    expect(encrypted1.iv).not.toBe(encrypted2.iv);
  });
});

describe("Vault item encryption round-trip", () => {
  it("decrypts back to the original data after encrypting", async () => {
    const symmetricKey = await generateSymmetricKey();
    const itemData = {
      name: "Test Service",
      username: "testuser",
      password: "testpass123",
      notes: "some notes",
    };

    const encrypted = await encryptVaultItem(itemData, symmetricKey);
    const decrypted = await decryptVaultItem(encrypted.ciphertext, encrypted.iv, symmetricKey);

    expect(decrypted).toEqual(itemData);
  });
});