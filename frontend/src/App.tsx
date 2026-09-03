import { useEffect, useState } from "react";
import {
  getHealth,
  register,
  login,
  saveToken,
  clearToken,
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

type VaultItemWithId = VaultItemData & { id: string };

const CLIPBOARD_CLEAR_DELAY_MS = 20000;

// Tracks a clipboard value that still needs clearing. If the tab loses focus
// before the timer fires, navigator.clipboard.readText() will fail — so we
// remember the pending clear and retry it once the tab regains focus.
let pendingClipboardClear: { text: string; expiresAt: number } | null = null;

async function tryClearClipboard() {
  if (!pendingClipboardClear || Date.now() < pendingClipboardClear.expiresAt) {
    return;
  }

  try {
    const currentClipboard = await navigator.clipboard.readText();
    if (currentClipboard === pendingClipboardClear.text) {
      await navigator.clipboard.writeText("");
    }
    pendingClipboardClear = null;
  } catch {
    // Still no permission or focus — will retry on the next visibilitychange.
  }
}

if (typeof document !== "undefined") {
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") {
      tryClearClipboard();
    }
  });
}

async function copyToClipboardWithAutoClear(text: string) {
  await navigator.clipboard.writeText(text);
  pendingClipboardClear = { text, expiresAt: Date.now() + CLIPBOARD_CLEAR_DELAY_MS };

  setTimeout(tryClearClipboard, CLIPBOARD_CLEAR_DELAY_MS);
}

// Small, square icon-only button used inside input rows (copy, show/hide).
function IconButton({
  icon,
  onClick,
  label,
}: {
  icon: string;
  onClick: () => void;
  label: string;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      aria-label={label}
      style={{
        width: "36px",
        height: "36px",
        flexShrink: 0,
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
        padding: 0,
      }}
    >
      <i className={`ti ${icon}`} style={{ fontSize: "16px" }} aria-hidden="true"></i>
    </button>
  );
}

function App() {
  const [status, setStatus] = useState<string>("Checking...");
  const [email, setEmail] = useState<string>("");
  const [masterPassword, setMasterPassword] = useState<string>("");
  const [message, setMessage] = useState<string>("");

  const [symmetricKey, setSymmetricKey] = useState<CryptoKey | null>(null);
  const [vaultItems, setVaultItems] = useState<VaultItemWithId[]>([]);
  const [searchQuery, setSearchQuery] = useState<string>("");

  const [itemName, setItemName] = useState<string>("");
  const [itemUsername, setItemUsername] = useState<string>("");
  const [itemPassword, setItemPassword] = useState<string>("");
  const [itemNotes, setItemNotes] = useState<string>("");
  const [editingItemId, setEditingItemId] = useState<string | null>(null);

  const [viewingItem, setViewingItem] = useState<VaultItemWithId | null>(null);
  const [showPassword, setShowPassword] = useState<boolean>(false);
  const [showFormPassword, setShowFormPassword] = useState<boolean>(false);
  const [isAddingNew, setIsAddingNew] = useState<boolean>(false);
  // Blocks a second submit while an Argon2id derivation / request is in flight.
  const [isBusy, setIsBusy] = useState<boolean>(false);

  useEffect(() => {
    getHealth()
      .then((data) => setStatus(data.status))
      .catch(() => setStatus("Backend connection failed"));
  }, []);

  async function handleRegister(e: React.MouseEvent<HTMLButtonElement>) {
    e.preventDefault();
    if (isBusy) return;

    if (masterPassword.length < 8) {
      setMessage("Master password must be at least 8 characters.");
      return;
    }

    setIsBusy(true);
    setMessage("Registering...");

    try {
      const masterKey = await deriveMasterKey(masterPassword, email);
      const authHash = await deriveAuthHash(masterKey, email);
      const newSymmetricKey = await generateSymmetricKey();
      const encrypted = await encryptSymmetricKey(newSymmetricKey, masterKey);

      await register({
        email,
        authHash,
        encryptedSymmetricKey: encrypted.ciphertext,
        iv: encrypted.iv,
      });

      setMessage("Account created. You can log in now.");
    } catch (error) {
      setMessage(error instanceof Error ? `Error: ${error.message}` : "Unknown error.");
    } finally {
      setIsBusy(false);
    }
  }

  async function handleLogin(e: React.FormEvent) {
    e.preventDefault();
    if (isBusy) return;
    setIsBusy(true);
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

      setSymmetricKey(decryptedSymmetricKey);
      setMessage("");
      setMasterPassword("");

      await loadVaultItems(decryptedSymmetricKey);
    } catch (error) {
      setMessage(error instanceof Error ? `Error: ${error.message}` : "Unknown error.");
    } finally {
      setIsBusy(false);
    }
  }

  function handleLogout() {
    clearToken();
    setSymmetricKey(null);
    setVaultItems([]);
    setEmail("");
    setMasterPassword("");
    setMessage("");
  }

  async function loadVaultItems(key: CryptoKey) {
    try {
      const encryptedItems = await getVaultItems();

      const decryptedItems = await Promise.all(
        encryptedItems.map(async (item) => {
          const decrypted = await decryptVaultItem(item.encryptedData, item.iv, key);
          return { ...decrypted, id: item.id };
        })
      );

      setVaultItems(decryptedItems);
    } catch (error) {
      setMessage(error instanceof Error ? `Error: ${error.message}` : "Unknown error.");
    }
  }

  async function handleSaveVaultItem(e: React.FormEvent) {
    e.preventDefault();

    if (!symmetricKey || isBusy) return;
    setIsBusy(true);

    const isEditing = editingItemId !== null;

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
      } else {
        await createVaultItem({
          encryptedData: encrypted.ciphertext,
          iv: encrypted.iv,
        });
      }

      setItemName("");
      setItemUsername("");
      setItemPassword("");
      setItemNotes("");
      setEditingItemId(null);

      await loadVaultItems(symmetricKey);
    } catch (error) {
      setMessage(error instanceof Error ? `Error: ${error.message}` : "Unknown error.");
    } finally {
      setIsBusy(false);
    }
  }

  function handleStartEdit(item: VaultItemWithId) {
    setItemName(item.name);
    setItemUsername(item.username);
    setItemPassword(item.password);
    setItemNotes(item.notes);
    setEditingItemId(item.id);
  }

  function handleCancelEdit() {
    setItemName("");
    setItemUsername("");
    setItemPassword("");
    setItemNotes("");
    setEditingItemId(null);
  }

  async function handleDeleteVaultItem(id: string) {
    if (!symmetricKey) return;

    try {
      await deleteVaultItem(id);

      if (editingItemId === id) {
        handleCancelEdit();
      }

      await loadVaultItems(symmetricKey);
    } catch (error) {
      setMessage(error instanceof Error ? `Error: ${error.message}` : "Unknown error.");
    }
  }

  function closeModal() {
    setViewingItem(null);
    setIsAddingNew(false);
    handleCancelEdit();
  }

  const filteredItems = vaultItems.filter((item) =>
    item.name.toLowerCase().includes(searchQuery.toLowerCase())
  );

  const isModalOpen = viewingItem !== null || isAddingNew;
  const isFormMode = isAddingNew || editingItemId !== null;

  // Close the modal on Escape.
  useEffect(() => {
    if (!isModalOpen) return;
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === "Escape") closeModal();
    }
    document.addEventListener("keydown", onKeyDown);
    return () => document.removeEventListener("keydown", onKeyDown);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [isModalOpen]);

  // --- Logged-out view: just the auth card ---
  if (!symmetricKey) {
    return (
      <div
        style={{
          minHeight: "100vh",
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
        }}
      >
        <div
          style={{
            background: "var(--bg-card)",
            border: "1px solid var(--border)",
            borderRadius: "12px",
            padding: "2rem",
            width: "360px",
          }}
        >
          <h1 style={{ marginTop: 0 }}>Password Manager</h1>
          <p style={{ color: "var(--text-secondary)", fontSize: "13px" }}>
            Backend status: <strong>{status}</strong>
          </p>

          <form onSubmit={handleLogin}>
            <label style={{ fontSize: "13px", color: "var(--text-secondary)" }}>
              Email
            </label>
            <input
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              style={{ width: "100%", marginTop: "4px", marginBottom: "12px" }}
            />

            <label style={{ fontSize: "13px", color: "var(--text-secondary)" }}>
              Master password
            </label>
            <input
              type="password"
              value={masterPassword}
              onChange={(e) => setMasterPassword(e.target.value)}
              style={{ width: "100%", marginTop: "4px", marginBottom: "16px" }}
            />

            <div style={{ display: "flex", gap: "8px" }}>
              <button type="submit" className="primary" style={{ flex: 1 }} disabled={isBusy}>
                Log in
              </button>
              <button type="button" onClick={handleRegister} style={{ flex: 1 }} disabled={isBusy}>
                Register
              </button>
            </div>
          </form>

          {message && (
            <p style={{ fontSize: "13px", color: "var(--text-secondary)", marginTop: "12px" }}>
              {message}
            </p>
          )}
        </div>
      </div>
    );
  }

  // --- Logged-in view: the vault ---
  return (
    <div style={{ maxWidth: "480px", margin: "0 auto", padding: "1.5rem" }}>
      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          marginBottom: "1rem",
        }}
      >
        <h1 style={{ margin: 0 }}>My vault</h1>
        <div style={{ display: "flex", gap: "8px" }}>
          <button
            className="primary"
            onClick={() => {
              setIsAddingNew(true);
              setItemName("");
              setItemUsername("");
              setItemPassword("");
              setItemNotes("");
            }}
            style={{ display: "flex", alignItems: "center", gap: "6px" }}
          >
            <i className="ti ti-plus" aria-hidden="true"></i>
            New item
          </button>
          <button onClick={handleLogout} style={{ display: "flex", alignItems: "center", gap: "6px" }}>
            <i className="ti ti-logout" aria-hidden="true"></i>
            Log out
          </button>
        </div>
      </div>

      <div style={{ position: "relative", marginBottom: "1rem" }}>
        <i
          className="ti ti-search"
          style={{
            position: "absolute",
            left: "12px",
            top: "50%",
            transform: "translateY(-50%)",
            fontSize: "16px",
            color: "var(--text-muted)",
          }}
          aria-hidden="true"
        ></i>
        <input
          type="text"
          placeholder="Search vault"
          value={searchQuery}
          onChange={(e) => setSearchQuery(e.target.value)}
          style={{ width: "100%", paddingLeft: "36px" }}
        />
      </div>

      {message && (
        <p style={{ fontSize: "13px", color: "var(--text-secondary)" }}>{message}</p>
      )}

      <div
        style={{
          border: "1px solid var(--border)",
          borderRadius: "var(--radius)",
          overflow: "hidden",
          marginBottom: "1.5rem",
        }}
      >
        {filteredItems.length === 0 && (
          <p
            style={{
              padding: "1rem",
              color: "var(--text-muted)",
              fontSize: "14px",
              margin: 0,
            }}
          >
            No items yet.
          </p>
        )}
        {filteredItems.map((item) => (
          <div
            key={item.id}
            onClick={() => {
              setViewingItem(item);
              setShowPassword(false);
            }}
            style={{
              display: "flex",
              alignItems: "center",
              gap: "12px",
              padding: "12px 14px",
              borderBottom: "1px solid var(--border)",
              background: "var(--bg-card)",
              cursor: "pointer",
            }}
          >
            <div
              style={{
                width: "36px",
                height: "36px",
                borderRadius: "8px",
                background: "var(--bg-input)",
                display: "flex",
                alignItems: "center",
                justifyContent: "center",
                flexShrink: 0,
              }}
            >
              <i className="ti ti-key" style={{ fontSize: "16px", color: "var(--accent)" }} aria-hidden="true"></i>
            </div>
            <div style={{ flex: 1, minWidth: 0 }}>
              <p style={{ margin: 0, fontWeight: 500 }}>{item.name}</p>
              <p
                style={{
                  margin: 0,
                  fontSize: "13px",
                  color: "var(--text-muted)",
                  whiteSpace: "nowrap",
                  overflow: "hidden",
                  textOverflow: "ellipsis",
                }}
              >
                {item.username}
              </p>
            </div>
            <i
              className="ti ti-chevron-right"
              style={{ fontSize: "16px", color: "var(--text-muted)", flexShrink: 0 }}
              aria-hidden="true"
            ></i>
          </div>
        ))}
      </div>

      {isModalOpen && (
        <div
          style={{
            position: "fixed",
            inset: 0,
            background: "rgba(0,0,0,0.6)",
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            zIndex: 100,
          }}
          onClick={closeModal}
        >
          <div
            onClick={(e) => e.stopPropagation()}
            style={{
              background: "var(--bg-card)",
              border: "1px solid var(--border)",
              borderRadius: "12px",
              padding: "1.5rem",
              width: "360px",
              maxWidth: "calc(100vw - 2rem)",
              boxSizing: "border-box",
            }}
          >
            <div
              style={{
                display: "flex",
                justifyContent: "space-between",
                alignItems: "center",
                marginBottom: "1rem",
              }}
            >
              <h2 style={{ margin: 0 }}>
                {isAddingNew
                  ? "New item"
                  : editingItemId
                  ? "Edit item"
                  : viewingItem?.name}
              </h2>
              <button
                type="button"
                onClick={closeModal}
                aria-label="Close"
                style={{
                  width: "32px",
                  height: "32px",
                  flexShrink: 0,
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "center",
                  padding: 0,
                }}
              >
                <i className="ti ti-x" style={{ fontSize: "16px" }} aria-hidden="true"></i>
              </button>
            </div>

            {isFormMode ? (
              <form
                onSubmit={async (e) => {
                  await handleSaveVaultItem(e);
                  setViewingItem(null);
                  setIsAddingNew(false);
                }}
              >
                <input
                  type="text"
                  placeholder="Name"
                  value={itemName}
                  onChange={(e) => setItemName(e.target.value)}
                  required
                  style={{ width: "100%", marginBottom: "8px", boxSizing: "border-box" }}
                />
                <input
                  type="text"
                  placeholder="Username"
                  value={itemUsername}
                  onChange={(e) => setItemUsername(e.target.value)}
                  style={{ width: "100%", marginBottom: "8px", boxSizing: "border-box" }}
                />
                <div style={{ display: "flex", gap: "8px", marginBottom: "8px" }}>
                  <input
                    type={showFormPassword ? "text" : "password"}
                    placeholder="Password"
                    value={itemPassword}
                    onChange={(e) => setItemPassword(e.target.value)}
                    style={{ flex: "1 1 auto", minWidth: 0, boxSizing: "border-box" }}
                  />
                  <IconButton
                    icon={showFormPassword ? "ti-eye-off" : "ti-eye"}
                    label={showFormPassword ? "Hide password" : "Show password"}
                    onClick={() => setShowFormPassword(!showFormPassword)}
                  />
                </div>
                <textarea
                  placeholder="Notes"
                  value={itemNotes}
                  onChange={(e) => setItemNotes(e.target.value)}
                  style={{ width: "100%", marginBottom: "12px", boxSizing: "border-box" }}
                />
                <button type="submit" className="primary" style={{ width: "100%" }} disabled={isBusy}>
                  {isBusy ? "Saving…" : "Save"}
                </button>
              </form>
            ) : (
              viewingItem && (
                <>
                  <label style={{ fontSize: "12px", color: "var(--text-secondary)" }}>
                    Username
                  </label>
                  <div
                    style={{
                      display: "flex",
                      gap: "8px",
                      marginBottom: "12px",
                      marginTop: "4px",
                    }}
                  >
                    <input
                      type="text"
                      value={viewingItem.username}
                      readOnly
                      style={{ flex: "1 1 auto", minWidth: 0, boxSizing: "border-box" }}
                    />
                    <IconButton
                      icon="ti-copy"
                      label="Copy username"
                      onClick={() => copyToClipboardWithAutoClear(viewingItem.username)}
                    />
                  </div>

                  <label style={{ fontSize: "12px", color: "var(--text-secondary)" }}>
                    Password
                  </label>
                  <div
                    style={{
                      display: "flex",
                      gap: "8px",
                      marginBottom: "12px",
                      marginTop: "4px",
                    }}
                  >
                    <input
                      type={showPassword ? "text" : "password"}
                      value={viewingItem.password}
                      readOnly
                      style={{ flex: "1 1 auto", minWidth: 0, boxSizing: "border-box" }}
                    />
                    <IconButton
                      icon={showPassword ? "ti-eye-off" : "ti-eye"}
                      label={showPassword ? "Hide password" : "Show password"}
                      onClick={() => setShowPassword(!showPassword)}
                    />
                    <IconButton
                      icon="ti-copy"
                      label="Copy password"
                      onClick={() => copyToClipboardWithAutoClear(viewingItem.password)}
                    />
                  </div>

                  {viewingItem.notes && (
                    <>
                      <label style={{ fontSize: "12px", color: "var(--text-secondary)" }}>
                        Notes
                      </label>
                      <p style={{ marginTop: "4px", marginBottom: "12px" }}>
                        {viewingItem.notes}
                      </p>
                    </>
                  )}

                  <div style={{ display: "flex", gap: "8px" }}>
                    <button
                      type="button"
                      style={{
                        flex: 1,
                        display: "flex",
                        alignItems: "center",
                        justifyContent: "center",
                        gap: "6px",
                      }}
                      onClick={() => handleStartEdit(viewingItem)}
                    >
                      <i className="ti ti-edit" aria-hidden="true"></i>
                      Edit
                    </button>
                    <button
                      type="button"
                      className="danger"
                      style={{
                        flex: 1,
                        display: "flex",
                        alignItems: "center",
                        justifyContent: "center",
                        gap: "6px",
                      }}
                      onClick={() => {
                        if (
                          !window.confirm(
                            `Delete "${viewingItem.name}"? This cannot be undone.`
                          )
                        ) {
                          return;
                        }
                        handleDeleteVaultItem(viewingItem.id);
                        setViewingItem(null);
                      }}
                    >
                      <i className="ti ti-trash" aria-hidden="true"></i>
                      Delete
                    </button>
                  </div>
                </>
              )
            )}
          </div>
        </div>
      )}
    </div>
  );
}

export default App;