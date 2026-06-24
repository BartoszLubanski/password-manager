import { useEffect, useState } from "react";
import { getHealth } from "./api";
import {
  deriveMasterKey,
  deriveAuthHash,
  generateSymmetricKey,
  encryptSymmetricKey,
  decryptSymmetricKey,
  bytesToHex
} from "./crypto";

function App() {
  const [status, setStatus] = useState<string>("Checking...");
  const [masterKey, setMasterKey] = useState<string>("");
  const [authHash, setAuthHash] = useState<string>("");
  const [symmetricKeyTest, setSymmetricKeyTest] = useState<string>("");

  useEffect(() => {
    getHealth()
      .then((data) => setStatus(data.status))
      .catch(() => setStatus("Backend connection failed"));
  }, []);

  async function handleTestCrypto() {
    const key = await deriveMasterKey("MySecretPassword123", "test@example.com");
    setMasterKey(key);

    const hash = await deriveAuthHash(key, "test@example.com");
    setAuthHash(hash);

    // Generate a new random Symmetric Key
    const symmetricKey = await generateSymmetricKey();

    // Encrypt it using the Master Key
    const encrypted = await encryptSymmetricKey(symmetricKey, key);

    // Decrypt it back, to verify the round-trip works
    const decryptedKey = await decryptSymmetricKey(
      encrypted.ciphertext,
      encrypted.iv,
      key
    );

    // Export both keys to raw bytes to compare them directly
    const originalRaw = await window.crypto.subtle.exportKey("raw", symmetricKey);
    const decryptedRaw = await window.crypto.subtle.exportKey("raw", decryptedKey);

    const matches =
      bytesToHex(new Uint8Array(originalRaw)) ===
      bytesToHex(new Uint8Array(decryptedRaw));

    setSymmetricKeyTest(
      `Encrypted: ${encrypted.ciphertext.slice(0, 32)}... | Round-trip match: ${matches}`
    );
  }

  return (
    <div style={{ padding: "2rem", fontFamily: "sans-serif" }}>
      <h1>Password Manager</h1>
      <p>
        Backend status: <strong>{status}</strong>
      </p>
      <button onClick={handleTestCrypto}>Test Argon2id</button>
      {masterKey && (
        <p style={{ wordBreak: "break-all" }}>
          Master Key (stays in browser): <code>{masterKey}</code>
        </p>
      )}
      {authHash && (
        <p style={{ wordBreak: "break-all" }}>
          Auth Hash (sent to server): <code>{authHash}</code>
        </p>
      )}
      {symmetricKeyTest && (
        <p style={{ wordBreak: "break-all" }}>
          Symmetric Key test: <code>{symmetricKeyTest}</code>
        </p>
      )}
    </div>
  );
}

export default App;