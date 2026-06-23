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