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

type VaultItemWithId = VaultItemData & { id: string; updatedAt: string };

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

const formLabelStyle: React.CSSProperties = {
  display: "block",
  fontSize: "12px",
  color: "var(--text-secondary)",
  margin: "12px 0 4px",
};

const readRowStyle: React.CSSProperties = {
  display: "flex",
  alignItems: "center",
  gap: "8px",
  padding: "10px 12px",
};

function formatModified(iso: string): string {
  const date = new Date(iso);
  return Number.isNaN(date.getTime())
    ? ""
    : date.toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric" });
}

// Small, square icon-only button used inside input rows (copy, show/hide).
// `success` marks a just-completed action (e.g. copied) with the success colour.
function IconButton({
  icon,
  onClick,
  label,
  success = false,
}: {
  icon: string;
  onClick: () => void;
  label: string;
  success?: boolean;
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
        ...(success
          ? { borderColor: "var(--success)", color: "var(--success)" }
          : {}),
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
  const [showLoginPassword, setShowLoginPassword] = useState<boolean>(false);
  const [authMode, setAuthMode] = useState<"login" | "register">("login");
  // Which field was just copied (drives the check mark and the clipboard notice).
  const [copiedField, setCopiedField] = useState<"username" | "password" | null>(null);
  const [nameError, setNameError] = useState<boolean>(false);
  // Items the server returned but the browser could not decrypt (shown as a warning).
  const [hiddenCount, setHiddenCount] = useState<number>(0);
  const [isAddingNew, setIsAddingNew] = useState<boolean>(false);
  // Blocks a second submit while an Argon2id derivation / request is in flight.
  const [isBusy, setIsBusy] = useState<boolean>(false);

  useEffect(() => {
    getHealth()
      .then((data) => setStatus(data.status))
      .catch(() => setStatus("Backend connection failed"));
  }, []);

  function switchAuthMode(mode: "login" | "register") {
    setAuthMode(mode);
    setMessage("");
  }

  async function handleRegister(e: React.FormEvent) {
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

      setAuthMode("login");
      setMasterPassword("");
      setMessage("Account created. Log in with your new master password.");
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
    // Drop every decrypted value that lives in UI state so nothing from this
    // session can reappear for the next user of the same tab.
    handleCancelEdit();
    setViewingItem(null);
    setIsAddingNew(false);
    setShowPassword(false);
    setShowFormPassword(false);
    setShowLoginPassword(false);
    setCopiedField(null);
    setNameError(false);
    setHiddenCount(0);
    setSearchQuery("");
    setEmail("");
    setMasterPassword("");
    setMessage("");
  }

  async function loadVaultItems(key: CryptoKey) {
    try {
      const encryptedItems = await getVaultItems();

      // One item that fails to decrypt (corruption or tampering — AES-GCM rejects
      // it) must not hide the rest of the vault, so settle each item on its own.
      const results = await Promise.allSettled(
        encryptedItems.map(async (item) => {
          const decrypted = await decryptVaultItem(item.encryptedData, item.iv, key);
          return { ...decrypted, id: item.id, updatedAt: item.updatedAt };
        })
      );

      const decryptedItems = results.flatMap((result) =>
        result.status === "fulfilled" ? [result.value] : []
      );
      const failedCount = results.length - decryptedItems.length;

      setVaultItems(decryptedItems);
      setHiddenCount(failedCount);
      setMessage(
        failedCount > 0
          ? `${failedCount} item(s) could not be decrypted and are hidden. The data may be corrupted or tampered with.`
          : ""
      );
    } catch (error) {
      setMessage(error instanceof Error ? `Error: ${error.message}` : "Unknown error.");
    }
  }

  // Resolves to true only when the item was actually saved, so the caller can keep
  // the form open (with the user's input) after a failure.
  async function handleSaveVaultItem(e: React.FormEvent): Promise<boolean> {
    e.preventDefault();

    if (!symmetricKey || isBusy) return false;
    setIsBusy(true);
    setMessage("");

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
      return true;
    } catch (error) {
      setMessage(error instanceof Error ? `Error: ${error.message}` : "Unknown error.");
      return false;
    } finally {
      setIsBusy(false);
    }
  }

  function handleStartEdit(item: VaultItemWithId) {
    setNameError(false);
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
    setNameError(false);
    setCopiedField(null);
    handleCancelEdit();
  }

  async function handleCopy(field: "username" | "password", text: string) {
    await copyToClipboardWithAutoClear(text);
    setCopiedField(field);
    // The clipboard itself is cleared after the same delay, so the notice follows it.
    setTimeout(
      () => setCopiedField((current) => (current === field ? null : current)),
      CLIPBOARD_CLEAR_DELAY_MS
    );
  }

  function openNewItemForm() {
    setNameError(false);
    setIsAddingNew(true);
    setEditingItemId(null);
    setItemName("");
    setItemUsername("");
    setItemPassword("");
    setItemNotes("");
  }

  const filteredItems = vaultItems.filter((item) =>
    item.name.toLowerCase().includes(searchQuery.toLowerCase())
  );

  const isModalOpen = viewingItem !== null || isAddingNew;
  const isFormMode = isAddingNew || editingItemId !== null;
  const modifiedLabel = viewingItem ? formatModified(viewingItem.updatedAt) : "";
  const modalSubtitle = isFormMode
    ? "Encrypted on this device before it is saved."
    : modifiedLabel
    ? `Modified ${modifiedLabel}`
    : "";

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

  const serverOk = status === "ok";
  const serverChecking = status === "Checking...";
  const serverDotColor = serverOk
    ? "var(--success)"
    : serverChecking
    ? "var(--text-muted)"
    : "var(--danger)";
  const serverLabel = serverOk
    ? "Server connected"
    : serverChecking
    ? "Checking server…"
    : "Server unreachable";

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
          <div style={{ display: "flex", alignItems: "center", gap: "10px" }}>
            <span
              style={{
                width: "34px",
                height: "34px",
                borderRadius: "9px",
                background: "var(--accent-soft)",
                color: "var(--accent-text)",
                display: "flex",
                alignItems: "center",
                justifyContent: "center",
                flexShrink: 0,
              }}
            >
              <i className="ti ti-lock" style={{ fontSize: "18px" }} aria-hidden="true"></i>
            </span>
            <h1 style={{ margin: 0, fontSize: "20px" }}>Password Manager</h1>
          </div>
          <p style={{ fontSize: "13px", color: "var(--text-secondary)", margin: "10px 0 18px" }}>
            Your passwords are encrypted on this device before they reach the server.
          </p>

          <div
            style={{
              display: "grid",
              gridTemplateColumns: "1fr 1fr",
              gap: "3px",
              padding: "3px",
              marginBottom: "18px",
              background: "var(--bg-input)",
              borderRadius: "9px",
            }}
          >
            {(["login", "register"] as const).map((mode) => {
              const active = authMode === mode;
              return (
                <button
                  key={mode}
                  type="button"
                  aria-pressed={active}
                  onClick={() => switchAuthMode(mode)}
                  style={{
                    padding: "7px 8px",
                    fontSize: "13px",
                    borderRadius: "7px",
                    border: active ? "1px solid var(--border-strong)" : "1px solid transparent",
                    background: active ? "var(--bg-card)" : "transparent",
                    color: active ? "var(--text-primary)" : "var(--text-secondary)",
                  }}
                >
                  {mode === "login" ? "Log in" : "Create account"}
                </button>
              );
            })}
          </div>

          <form onSubmit={authMode === "login" ? handleLogin : handleRegister}>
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
            <div
              style={{
                display: "flex",
                gap: "8px",
                marginTop: "4px",
                marginBottom: authMode === "register" ? "6px" : "16px",
              }}
            >
              <input
                type={showLoginPassword ? "text" : "password"}
                value={masterPassword}
                onChange={(e) => setMasterPassword(e.target.value)}
                style={{ flex: "1 1 auto", minWidth: 0 }}
              />
              <IconButton
                icon={showLoginPassword ? "ti-eye-off" : "ti-eye"}
                label={showLoginPassword ? "Hide password" : "Show password"}
                onClick={() => setShowLoginPassword(!showLoginPassword)}
              />
            </div>

            {authMode === "register" && (
              <>
                <p style={{ fontSize: "12px", color: "var(--text-muted)", margin: "0 0 12px" }}>
                  At least 8 characters.
                </p>
                <p
                  style={{
                    display: "flex",
                    gap: "8px",
                    alignItems: "flex-start",
                    fontSize: "12px",
                    color: "var(--text-secondary)",
                    margin: "0 0 16px",
                  }}
                >
                  <i
                    className="ti ti-shield-check"
                    style={{ fontSize: "16px", color: "var(--accent-text)", flexShrink: 0 }}
                    aria-hidden="true"
                  ></i>
                  <span>
                    We cannot recover your master password. If you forget it, your vault cannot
                    be opened.
                  </span>
                </p>
              </>
            )}

            <button type="submit" className="primary" style={{ width: "100%" }} disabled={isBusy}>
              {authMode === "login" ? "Log in" : "Create account"}
            </button>
          </form>

          {message && (
            <p style={{ fontSize: "13px", color: "var(--text-secondary)", marginTop: "12px" }}>
              {message}
            </p>
          )}

          <p
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "center",
              gap: "6px",
              fontSize: "12px",
              color: "var(--text-secondary)",
              margin: "16px 0 0",
            }}
          >
            <span
              aria-hidden="true"
              style={{
                width: "7px",
                height: "7px",
                borderRadius: "50%",
                background: serverDotColor,
              }}
            ></span>
            {serverLabel}
          </p>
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
        <div>
          <h1 style={{ margin: 0 }}>My vault</h1>
          <p style={{ margin: "4px 0 0", fontSize: "12px", color: "var(--text-secondary)" }}>
            {vaultItems.length} {vaultItems.length === 1 ? "item" : "items"}
          </p>
        </div>
        <div style={{ display: "flex", gap: "8px" }}>
          {(vaultItems.length > 0 || hiddenCount > 0) && (
            <button
              className="primary"
              onClick={openNewItemForm}
              style={{ display: "flex", alignItems: "center", gap: "6px" }}
            >
              <i className="ti ti-plus" aria-hidden="true"></i>
              New item
            </button>
          )}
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
          border: vaultItems.length === 0 ? "none" : "1px solid var(--border)",
          borderRadius: "var(--radius)",
          overflow: "hidden",
          marginBottom: "1.5rem",
        }}
      >
        {vaultItems.length === 0 && hiddenCount === 0 && (
          <div
            style={{
              border: "1px dashed var(--border-strong)",
              borderRadius: "12px",
              padding: "32px 20px",
              textAlign: "center",
              background: "var(--bg-card)",
            }}
          >
            <i
              className="ti ti-key"
              style={{ fontSize: "28px", color: "var(--accent)" }}
              aria-hidden="true"
            ></i>
            <p style={{ margin: "8px 0 4px", fontWeight: 600 }}>Your vault is empty</p>
            <p style={{ margin: "0 0 16px", fontSize: "13px", color: "var(--text-secondary)" }}>
              Items you add are encrypted on this device before they are saved.
            </p>
            <button
              className="primary"
              onClick={openNewItemForm}
              style={{ display: "inline-flex", alignItems: "center", gap: "6px" }}
            >
              <i className="ti ti-plus" aria-hidden="true"></i>
              Add your first item
            </button>
          </div>
        )}
        {vaultItems.length > 0 && filteredItems.length === 0 && (
          <p
            style={{
              padding: "1rem",
              color: "var(--text-muted)",
              fontSize: "14px",
              margin: 0,
            }}
          >
            No matching items.
          </p>
        )}
        {filteredItems.map((item) => (
          <div
            key={item.id}
            onClick={() => {
              setViewingItem(item);
              setShowPassword(false);
              setCopiedField(null);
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
                background: "var(--accent-soft)",
                color: "var(--accent-text)",
                fontWeight: 700,
                fontSize: "15px",
                display: "flex",
                alignItems: "center",
                justifyContent: "center",
                flexShrink: 0,
              }}
              aria-hidden="true"
            >
              {(Array.from(item.name.trim())[0] ?? "?").toUpperCase()}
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
              width: "400px",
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
              <div style={{ display: "flex", alignItems: "center", gap: "12px", minWidth: 0 }}>
                {!isFormMode && viewingItem && (
                  <div
                    aria-hidden="true"
                    style={{
                      width: "40px",
                      height: "40px",
                      borderRadius: "9px",
                      background: "var(--accent-soft)",
                      color: "var(--accent-text)",
                      fontWeight: 700,
                      fontSize: "16px",
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "center",
                      flexShrink: 0,
                    }}
                  >
                    {(Array.from(viewingItem.name.trim())[0] ?? "?").toUpperCase()}
                  </div>
                )}
                <div style={{ minWidth: 0 }}>
                  <h2 style={{ margin: 0, fontSize: "20px", overflowWrap: "anywhere" }}>
                    {isAddingNew
                      ? "New item"
                      : editingItemId
                      ? "Edit item"
                      : viewingItem?.name}
                  </h2>
                  {modalSubtitle && (
                    <p style={{ margin: "3px 0 0", fontSize: "12px", color: "var(--text-secondary)" }}>
                      {modalSubtitle}
                    </p>
                  )}
                </div>
              </div>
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
                  if (itemName.trim() === "") {
                    e.preventDefault();
                    setNameError(true);
                    return;
                  }
                  const saved = await handleSaveVaultItem(e);
                  if (saved) {
                    setViewingItem(null);
                    setIsAddingNew(false);
                  }
                }}
              >
                <label htmlFor="item-name" style={{ ...formLabelStyle, marginTop: 0 }}>
                  Name
                </label>
                <input
                  id="item-name"
                  type="text"
                  placeholder="e.g. GitHub"
                  value={itemName}
                  onChange={(e) => {
                    setItemName(e.target.value);
                    if (nameError) setNameError(false);
                  }}
                  aria-invalid={nameError}
                  aria-describedby={nameError ? "item-name-error" : undefined}
                  style={{
                    width: "100%",
                    boxSizing: "border-box",
                    ...(nameError ? { borderColor: "var(--danger)" } : {}),
                  }}
                />
                {nameError && (
                  <p
                    id="item-name-error"
                    style={{ margin: "6px 0 0", fontSize: "12px", color: "#f0a8a5" }}
                  >
                    Please enter a name.
                  </p>
                )}
                <label htmlFor="item-username" style={formLabelStyle}>
                  Username
                </label>
                <input
                  id="item-username"
                  type="text"
                  value={itemUsername}
                  onChange={(e) => setItemUsername(e.target.value)}
                  style={{ width: "100%", boxSizing: "border-box" }}
                />
                <label htmlFor="item-password" style={formLabelStyle}>
                  Password
                </label>
                <div style={{ display: "flex", gap: "8px" }}>
                  <input
                    id="item-password"
                    type={showFormPassword ? "text" : "password"}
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
                <label htmlFor="item-notes" style={formLabelStyle}>
                  Notes
                </label>
                <textarea
                  id="item-notes"
                  placeholder="Optional"
                  value={itemNotes}
                  onChange={(e) => setItemNotes(e.target.value)}
                  style={{ width: "100%", marginBottom: "12px", boxSizing: "border-box" }}
                />
                {message && (
                  <p style={{ fontSize: "13px", color: "var(--text-secondary)", margin: "0 0 12px" }}>
                    {message}
                  </p>
                )}
                <div
                  style={{
                    display: "flex",
                    justifyContent: "flex-end",
                    gap: "8px",
                    marginTop: "8px",
                  }}
                >
                  <button
                    type="button"
                    onClick={closeModal}
                    style={{ border: "1px solid transparent", color: "var(--text-secondary)" }}
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    className="primary"
                    style={{ padding: "10px 22px" }}
                    disabled={isBusy}
                  >
                    {isBusy ? "Saving…" : "Save"}
                  </button>
                </div>
              </form>
            ) : (
              viewingItem && (
                <>
                  <div
                    style={{
                      border: "1px solid var(--border)",
                      borderRadius: "var(--radius)",
                      background: "var(--bg-input)",
                    }}
                  >
                    <div style={{ ...readRowStyle, borderBottom: "1px solid var(--border)" }}>
                      <div style={{ flex: 1, minWidth: 0 }}>
                        <div style={{ fontSize: "12px", color: "var(--text-secondary)" }}>
                          Username
                        </div>
                        <div style={{ fontSize: "14px", overflowWrap: "anywhere" }}>
                          {viewingItem.username || "—"}
                        </div>
                      </div>
                      <IconButton
                        icon={copiedField === "username" ? "ti-check" : "ti-copy"}
                        success={copiedField === "username"}
                        label="Copy username"
                        onClick={() => handleCopy("username", viewingItem.username)}
                      />
                    </div>
                    <div style={readRowStyle}>
                      <div style={{ flex: 1, minWidth: 0 }}>
                        <div style={{ fontSize: "12px", color: "var(--text-secondary)" }}>
                          Password
                        </div>
                        <div style={{ fontSize: "14px", overflowWrap: "anywhere" }}>
                          {viewingItem.password
                            ? showPassword
                              ? viewingItem.password
                              : "••••••••••••"
                            : "—"}
                        </div>
                      </div>
                      <div style={{ display: "flex", gap: "6px" }}>
                        <IconButton
                          icon={showPassword ? "ti-eye-off" : "ti-eye"}
                          label={showPassword ? "Hide password" : "Show password"}
                          onClick={() => setShowPassword(!showPassword)}
                        />
                        <IconButton
                          icon={copiedField === "password" ? "ti-check" : "ti-copy"}
                          success={copiedField === "password"}
                          label="Copy password"
                          onClick={() => handleCopy("password", viewingItem.password)}
                        />
                      </div>
                    </div>
                  </div>

                  {copiedField && (
                    <p
                      style={{
                        display: "flex",
                        alignItems: "center",
                        gap: "8px",
                        margin: "12px 0 0",
                        fontSize: "12px",
                        color: "var(--text-secondary)",
                      }}
                    >
                      <i className="ti ti-check" style={{ color: "var(--success)" }} aria-hidden="true"></i>
                      {copiedField === "password" ? "Password" : "Username"} copied. Clipboard
                      clears in {CLIPBOARD_CLEAR_DELAY_MS / 1000} s.
                    </p>
                  )}

                  {viewingItem.notes && (
                    <div style={{ marginTop: "14px" }}>
                      <div style={{ fontSize: "12px", color: "var(--text-secondary)" }}>Notes</div>
                      <div
                        style={{
                          marginTop: "4px",
                          padding: "10px 12px",
                          border: "1px solid var(--border)",
                          borderRadius: "var(--radius)",
                          background: "var(--bg-input)",
                          fontSize: "14px",
                          whiteSpace: "pre-wrap",
                          overflowWrap: "anywhere",
                        }}
                      >
                        {viewingItem.notes}
                      </div>
                    </div>
                  )}

                  <div
                    style={{
                      display: "flex",
                      justifyContent: "space-between",
                      alignItems: "center",
                      marginTop: "20px",
                    }}
                  >
                    <button
                      type="button"
                      style={{
                        display: "flex",
                        alignItems: "center",
                        gap: "6px",
                        border: "1px solid transparent",
                        color: "var(--danger)",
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
                    <button
                      type="button"
                      className="primary"
                      style={{
                        display: "flex",
                        alignItems: "center",
                        gap: "6px",
                        padding: "10px 22px",
                      }}
                      onClick={() => handleStartEdit(viewingItem)}
                    >
                      <i className="ti ti-edit" aria-hidden="true"></i>
                      Edit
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