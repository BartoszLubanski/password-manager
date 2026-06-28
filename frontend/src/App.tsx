import { useEffect, useState } from "react";
import {
  getHealth,
  register,
  login,
  saveToken,
  getMe,
  createVaultItem,
  getVaultItems,
  deleteVaultItem,
  updateVaultItem,
} from "./api";
import {
  deriveMasterKey,
  deriveAuthHash,
  generateSymmetricKey,
  encryptSymmetricKey,
  decryptSymmetricKey,
  encryptVaultItem,
  decryptVaultItem,
  type VaultItemData,
} from "./crypto";

function App() {
  const [status, setStatus] = useState<string>("Checking...");
  const [email, setEmail] = useState<string>("");
  const [masterPassword, setMasterPassword] = useState<string>("");
  const [message, setMessage] = useState<string>("");
  const [vaultItems, setVaultItems] = useState<(VaultItemData & { id: string })[]>([]);
  const [editingItemId, setEditingItemId] = useState<string | null>(null);

  // The Symmetric Key only lives in memory — never persisted to localStorage,
  // since it can decrypt every vault entry. It's lost on page refresh, and
  // the user must log in again to recover it (by re-deriving the Master Key).
  const [symmetricKey, setSymmetricKey] = useState<CryptoKey | null>(null);

  // Fields for the "add vault item" form.
  const [itemName, setItemName] = useState<string>("");
  const [itemUsername, setItemUsername] = useState<string>("");
  const [itemPassword, setItemPassword] = useState<string>("");
  const [itemNotes, setItemNotes] = useState<string>("");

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
      const newSymmetricKey = await generateSymmetricKey();
      const encrypted = await encryptSymmetricKey(newSymmetricKey, masterKey);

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
      const masterKey = await deriveMasterKey(masterPassword, email);
      const authHash = await deriveAuthHash(masterKey, email);

      const result = await login({ email, authHash });

      saveToken(result.token);

      const decryptedSymmetricKey = await decryptSymmetricKey(
        result.encryptedSymmetricKey,
        result.iv,
        masterKey
      );

      // Keep the Symmetric Key in memory so the vault form can use it.
      setSymmetricKey(decryptedSymmetricKey);

      setMessage("Logged in successfully! You can now add vault items below.");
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

  async function handleCreateVaultItem(e: React.FormEvent) {
    e.preventDefault();

    if (!symmetricKey) {
      setMessage("Error: You must be logged in to save a vault item.");
      return;
    }

    const isEditing = editingItemId !== null;
    setMessage(isEditing ? "Updating vault item..." : "Encrypting and saving vault item...");

    try {
      const itemData: VaultItemData = {
        name: itemName,
        username: itemUsername,
        password: itemPassword,
        notes: itemNotes,
      };

      const encrypted = await encryptVaultItem(itemData, symmetricKey);

      if (isEditing) {
        await updateVaultItem(editingItemId!, {
          encryptedData: encrypted.ciphertext,
          iv: encrypted.iv,
        });
        setMessage("Vault item updated!");
      } else {
        const result = await createVaultItem({
          encryptedData: encrypted.ciphertext,
          iv: encrypted.iv,
        });
        setMessage(`Vault item saved! ID: ${result.id}`);
      }

      setItemName("");
      setItemUsername("");
      setItemPassword("");
      setItemNotes("");
      setEditingItemId(null);

      await handleLoadVaultItems();
    } catch (error) {
      setMessage(error instanceof Error ? `Error: ${error.message}` : "Unknown error.");
    }
  }

  async function handleLoadVaultItems() {
    if (!symmetricKey) {
      setMessage("Error: You must be logged in to view vault items.");
      return;
    }

    setMessage("Loading vault items...");

    try {
      const encryptedItems = await getVaultItems();

      const decryptedItems = await Promise.all(
        encryptedItems.map(async (item) => {
          const decrypted = await decryptVaultItem(item.encryptedData, item.iv, symmetricKey);
          return { ...decrypted, id: item.id };
        })
      );

      setVaultItems(decryptedItems);
      setMessage(`Loaded ${decryptedItems.length} vault item(s).`);
    } catch (error) {
      setMessage(error instanceof Error ? `Error: ${error.message}` : "Unknown error.");
    }
  }

  function handleStartEdit(item: VaultItemData & { id: string }) {
    setItemName(item.name);
    setItemUsername(item.username);
    setItemPassword(item.password);
    setItemNotes(item.notes);
    setEditingItemId(item.id);
    setMessage(`Editing "${item.name}" — change the fields and click Save.`);
  }

  function handleCancelEdit() {
    setItemName("");
    setItemUsername("");
    setItemPassword("");
    setItemNotes("");
    setEditingItemId(null);
    setMessage("Edit cancelled.");
  }

  async function handleDeleteVaultItem(id: string) {
    setMessage("Deleting vault item...");

    try {
      await deleteVaultItem(id);
      setMessage("Vault item deleted.");
      await handleLoadVaultItems();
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

      <div style={{ display: "flex", gap: "0.5rem", marginBottom: "1rem" }}>
        <button onClick={handleRegister}>Register</button>
        <button onClick={handleLogin}>Login</button>
        <button onClick={handleWhoAmI}>Who am I?</button>
      </div>

      {message && <p style={{ wordBreak: "break-all" }}>{message}</p>}

      {symmetricKey && (
        <>
          <hr style={{ margin: "1.5rem 0" }} />
          <h2>Add Vault Item</h2>
          <form onSubmit={handleCreateVaultItem}>
            <div style={{ marginBottom: "0.5rem" }}>
              <label>
                Name
                <br />
                <input
                  type="text"
                  value={itemName}
                  onChange={(e) => setItemName(e.target.value)}
                  required
                  style={{ width: "100%", padding: "0.5rem" }}
                />
              </label>
            </div>

            <div style={{ marginBottom: "0.5rem" }}>
              <label>
                Username
                <br />
                <input
                  type="text"
                  value={itemUsername}
                  onChange={(e) => setItemUsername(e.target.value)}
                  style={{ width: "100%", padding: "0.5rem" }}
                />
              </label>
            </div>

            <div style={{ marginBottom: "0.5rem" }}>
              <label>
                Password
                <br />
                <input
                  type="text"
                  value={itemPassword}
                  onChange={(e) => setItemPassword(e.target.value)}
                  style={{ width: "100%", padding: "0.5rem" }}
                />
              </label>
            </div>

            <div style={{ marginBottom: "0.5rem" }}>
              <label>
                Notes
                <br />
                <textarea
                  value={itemNotes}
                  onChange={(e) => setItemNotes(e.target.value)}
                  style={{ width: "100%", padding: "0.5rem" }}
                />
              </label>
            </div>

            <div style={{ display: "flex", gap: "0.5rem" }}>
              <button type="submit">
                {editingItemId ? "Save Changes" : "Save Vault Item"}
              </button>
              {editingItemId && (
                <button type="button" onClick={handleCancelEdit}>
                  Cancel
                </button>
              )}
            </div>
          </form>

          <button onClick={handleLoadVaultItems} style={{ marginTop: "1rem" }}>
            Refresh Vault List
          </button>

          <ul style={{ marginTop: "1rem", padding: 0 }}>
            {vaultItems.map((item, index) => (
              <li
                key={index}
                style={{
                  listStyle: "none",
                  border: "1px solid #ccc",
                  borderRadius: "4px",
                  padding: "0.75rem",
                  marginBottom: "0.5rem",
                }}
              >
                <strong>{item.name}</strong>
                <br />
                Username: {item.username}
                <br />
                Password: {item.password}
                <br />
                {item.notes && (
                  <>
                    Notes: {item.notes}
                    <br />
                  </>
                )}
                <button onClick={() => handleStartEdit(item)}>Edit</button>{" "}
                <button onClick={() => handleDeleteVaultItem(item.id)}>
                  Delete
                </button>
              </li>
            ))}
          </ul>
        </>
      )}
    </div>
  );
}

export default App;