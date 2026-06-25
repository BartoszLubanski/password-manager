import { useEffect, useState } from "react";
import { getHealth, register } from "./api";
import {
  deriveMasterKey,
  deriveAuthHash,
  generateSymmetricKey,
  encryptSymmetricKey,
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
      // Derive the Master Key from the master password (never leaves the browser).
      const masterKey = await deriveMasterKey(masterPassword, email);

      // Derive the Authentication Hash (this is what gets sent to the server).
      const authHash = await deriveAuthHash(masterKey, email);

      // Generate a random Symmetric Key for encrypting vault entries.
      const symmetricKey = await generateSymmetricKey();

      // Encrypt the Symmetric Key using the Master Key.
      const encrypted = await encryptSymmetricKey(symmetricKey, masterKey);

      // Send only the Authentication Hash and the encrypted Symmetric Key — never the Master Key or plaintext password.
      const result = await register({
        email,
        authHash,
        encryptedSymmetricKey: encrypted.ciphertext,
        iv: encrypted.iv,
      });

      setMessage(`Registered successfully! User ID: ${result.id}`);
    } catch (error) {
      if (error instanceof Error) {
        setMessage(`Error: ${error.message}`);
      } else {
        setMessage("An unknown error occurred.");
      }
    }
  }

  return (
    <div style={{ padding: "2rem", fontFamily: "sans-serif", maxWidth: "400px" }}>
      <h1>Password Manager</h1>
      <p>
        Backend status: <strong>{status}</strong>
      </p>

      <form onSubmit={handleRegister}>
        <div style={{ marginBottom: "1rem" }}>
          <label>
            Email
            <br />
            <input
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              required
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
              required
              style={{ width: "100%", padding: "0.5rem" }}
            />
          </label>
        </div>

        <button type="submit">Register</button>
      </form>

      {message && <p>{message}</p>}
    </div>
  );
}

export default App;