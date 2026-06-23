import { useEffect, useState } from "react";
import { getHealth } from "./api";
import { deriveMasterKey, deriveAuthHash } from "./crypto";

function App() {
  const [status, setStatus] = useState<string>("Checking...");
  const [masterKey, setMasterKey] = useState<string>("");
  const [authHash, setAuthHash] = useState<string>("");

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
    </div>
  );
}

export default App;