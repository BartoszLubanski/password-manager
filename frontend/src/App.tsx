import { useEffect, useState } from "react";
import { getHealth, register, login, saveToken, getMe } from "./api";
import {
  deriveMasterKey,
  deriveAuthHash,
  generateSymmetricKey,
  encryptSymmetricKey,
  decryptSymmetricKey,
} from "./crypto";

function App() {
  const [status, setStatus] = useState<string>("Checking...");
  const [email, setEmail] = useState<string>("");
  const [masterPassword, setMasterPassword] = useState<string>("");
  const [message, setMessage] = useState<string>("");

  useEffect(() => {
    getHealth()
      .then((data) => setStatus(data.status))
      .catch(() => setStatus("Backend connection failed"));
  }, []);

  async function handleRegister(e: React.FormEvent) {
    e.preventDefault();
    setMessage("Registering...");

    try {
      const masterKey = await deriveMasterKey(masterPassword, email);
      const authHash = await deriveAuthHash(masterKey, email);
      const symmetricKey = await generateSymmetricKey();
      const encrypted = await encryptSymmetricKey(symmetricKey, masterKey);

      const result = await register({
        email,
        authHash,
        encryptedSymmetricKey: encrypted.ciphertext,
        iv: encrypted.iv,
      });

      setMessage(`Registered successfully! User ID: ${result.id}`);
    } catch (error) {
      setMessage(error instanceof Error ? `Error: ${error.message}` : "Unknown error.");
    }
  }

  async function handleLogin(e: React.FormEvent) {
    e.preventDefault();
    setMessage("Logging in...");

    try {
      // Re-derive the Master Key and Auth Hash from the entered credentials.
      const masterKey = await deriveMasterKey(masterPassword, email);
      const authHash = await deriveAuthHash(masterKey, email);

      // Send only the Auth Hash to the server for verification.
      const result = await login({ email, authHash });

      // Save the JWT so future requests can be authenticated.
      saveToken(result.token);

      const symmetricKey = await decryptSymmetricKey(
        result.encryptedSymmetricKey,
        result.iv,
        masterKey
      );

      // Export to raw bytes just to display something concrete for verification.
      const rawKey = await window.crypto.subtle.exportKey("raw", symmetricKey);
      const keyPreview = Array.from(new Uint8Array(rawKey))
        .slice(0, 8)
        .map((b) => b.toString(16).padStart(2, "0"))
        .join("");

      setMessage(`Logged in successfully! Symmetric Key (first 8 bytes): ${keyPreview}...`);
    } catch (error) {
      setMessage(error instanceof Error ? `Error: ${error.message}` : "Unknown error.");
    }
  }

  async function handleWhoAmI() {
      setMessage("Checking who am I...");

      try {
        const me = await getMe();
        setMessage(`You are logged in as: ${me.email} (ID: ${me.userId})`);
      } catch (error) {
        setMessage(error instanceof Error ? `Error: ${error.message}` : "Unknown error.");
      }
    }

  return (
    <div style={{ padding: "2rem", fontFamily: "sans-serif", maxWidth: "400px" }}>
      <h1>Password Manager</h1>
      <p>
        Backend status: <strong>{status}</strong>
      </p>

      <div style={{ marginBottom: "1rem" }}>
        <label>
          Email
          <br />
          <input
            type="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            style={{ width: "100%", padding: "0.5rem" }}
          />
        </label>
      </div>

      <div style={{ marginBottom: "1rem" }}>
        <label>
          Master Password
          <br />
          <input
            type="password"
            value={masterPassword}
            onChange={(e) => setMasterPassword(e.target.value)}
            style={{ width: "100%", padding: "0.5rem" }}
          />
        </label>
      </div>

      <div style={{ display: "flex", gap: "0.5rem" }}>
        <button onClick={handleRegister}>Register</button>
        <button onClick={handleLogin}>Login</button>
        <button onClick={handleWhoAmI}>Who am I?</button>
      </div>

      {message && <p style={{ wordBreak: "break-all" }}>{message}</p>}
    </div>
  );
}

export default App;