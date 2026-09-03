# Password Manager

[![CI](https://github.com/BartoszLubanski/password-manager/actions/workflows/ci.yml/badge.svg)](https://github.com/BartoszLubanski/password-manager/actions/workflows/ci.yml)

A **zero-knowledge** password manager, modelled on Bitwarden's architecture. All
cryptography — key derivation, encryption, decryption — happens in the browser.
The server never sees the master password, the derived keys, or the plaintext of
any stored entry. A database leak yields only opaque ciphertext.

This is an engineering thesis project. It has an implementation part (the app
below) and a research part: an empirical comparison of key-derivation functions
(PBKDF2 vs bcrypt vs Argon2id) under `backend.Benchmarks/`.

---

## How it works

Three secrets are derived from the master password, each with a distinct purpose:

| Secret | Derived from | Used for | Where it lives |
|---|---|---|---|
| **Master Key** | `Argon2id(master password, salt = email)` | Base key material | Browser memory only, never sent |
| **Auth Hash** | `Argon2id(Master Key, salt = email + ":auth")` | Proving "I know the password" to the server | Browser → server → DB (hashed again server-side) |
| **Symmetric Key** | Randomly generated per user (256-bit) | Encrypting the actual vault entries | Browser memory (plaintext) + server (only as ciphertext, wrapped by the Master Key) |

The Symmetric Key is a layer of indirection so that changing the master password
only re-encrypts that one key, not every vault entry.

```mermaid
flowchart TD
    subgraph browser [In the browser — master password, Master Key and Symmetric Key never leave]
        MP[Master password]
        MK[Master Key]
        SK["Symmetric Key<br/>(random, 256-bit)"]
        AHc[Auth Hash]
        ESKc["Encrypted Symmetric Key + IV"]
        VDc["Encrypted vault items<br/>(name, username, password, notes)"]

        MP -->|"Argon2id, salt = email"| MK
        MK -->|"Argon2id, salt = email + ':auth'"| AHc
        SK -->|"AES-256-GCM, key = Master Key"| ESKc
        SK -->|"AES-256-GCM per item, key = Symmetric Key"| VDc
    end

    subgraph server [Sent to the server and stored]
        AHs["Auth Hash<br/>(hashed again: salted PBKDF2)"]
        ESKs["Encrypted Symmetric Key + IV"]
        VDs["Encrypted vault items"]
    end

    AHc ==> AHs
    ESKc ==> ESKs
    VDc ==> VDs
```

### Registration

```mermaid
sequenceDiagram
    participant U as User
    participant B as Browser
    participant S as API
    participant DB as PostgreSQL

    U->>B: email + master password
    B->>B: Master Key = Argon2id(pw, salt = email)
    B->>B: Auth Hash = Argon2id(Master Key, salt = email + ":auth")
    B->>B: generate random Symmetric Key
    B->>B: Encrypted Symmetric Key = AES-256-GCM(Symmetric Key, key = Master Key)
    B->>S: POST /register { email, authHash, encryptedSymmetricKey, iv }
    S->>S: hash authHash again — PBKDF2-SHA256 + random salt
    S->>DB: store { email, hashed authHash, encrypted symmetric key }
    S-->>B: 201 Created
```

### Login

```mermaid
sequenceDiagram
    participant U as User
    participant B as Browser
    participant S as API

    U->>B: email + master password
    B->>B: re-derive Master Key and Auth Hash
    B->>S: POST /login { email, authHash }
    S->>S: verify authHash against stored PBKDF2 hash (constant time)
    S-->>B: 200 { encryptedSymmetricKey, iv, JWT }
    B->>B: Symmetric Key = AES-256-GCM-decrypt(encryptedSymmetricKey, key = Master Key)
    B->>S: GET /vault (Authorization: Bearer <JWT>)
    S-->>B: list of encrypted vault items
    B->>B: decrypt each item with the Symmetric Key
```

---

## Tech stack

- **Backend** — ASP.NET Core minimal API (.NET 10), Entity Framework Core
- **Frontend** — React 19 + TypeScript, Vite
- **Database** — PostgreSQL 16
- **Client crypto** — Argon2id via [`hash-wasm`](https://github.com/Daninet/hash-wasm); AES-256-GCM via the Web Crypto API
- **Auth** — JWT (HS256), 60-minute lifetime
- **Tests** — xUnit (backend), Vitest (frontend)
- **Benchmarks** — BenchmarkDotNet (research part)

## Repository layout

```
backend/              ASP.NET Core API (Program.cs holds all endpoints)
  Data/               EF Core DbContext
  Models/             entities + request DTOs
  Security/           AuthHashHasher (server-side hashing of the client auth hash)
  Validation/         InputLimits (payload format + size checks)
  Migrations/
backend.Tests/        xUnit tests (in-memory EF, no database needed)
backend.Benchmarks/   BenchmarkDotNet — PBKDF2 vs bcrypt vs Argon2id
frontend/
  src/crypto.ts       all client-side key derivation and encryption
  src/api.ts          typed API client
  src/App.tsx         UI (auth card + vault)
docker-compose.yml    PostgreSQL only
```

## API

| Method | Route | Auth | Purpose |
|---|---|---|---|
| `GET` | `/health` | — | Liveness check |
| `POST` | `/register` | — | Create account (rate limited, 3/min per IP) |
| `POST` | `/login` | — | Verify auth hash, return wrapped key + JWT (rate limited, 5/min per IP) |
| `GET` | `/me` | JWT | Current user id / email (from token claims) |
| `POST` | `/vault` | JWT | Create an encrypted vault item |
| `GET` | `/vault` | JWT | List the caller's encrypted vault items |
| `PUT` | `/vault/{id}` | JWT | Replace an item (ownership checked) |
| `DELETE` | `/vault/{id}` | JWT | Delete an item (ownership checked) |

---

## Running locally

**Prerequisites:** .NET 10 SDK, Node.js 22+, Docker (for PostgreSQL), and the EF
Core CLI (`dotnet tool install --global dotnet-ef`).

### 1. Database

```bash
docker compose up -d
```

Starts PostgreSQL 16 on `localhost:5432` (`postgres` / `devpassword123`, database
`passwordmanager`).

### 2. Backend

```bash
cp backend/appsettings.Development.json.example backend/appsettings.Development.json
dotnet ef database update --project backend
dotnet run --project backend
```

API on `http://localhost:5016`. `appsettings.Development.json` is gitignored; the
`.example` holds a dev-only `Jwt:Secret` (in production it must come from the
`Jwt__Secret` environment variable — the app refuses to start otherwise).

### 3. Frontend

```bash
cd frontend
npm install
npm run dev
```

App on `http://localhost:5173`. To point it at a different API, create
`frontend/.env` with `VITE_API_URL=https://your-api` (defaults to
`http://localhost:5016`).

---

## Tests

```bash
# Backend (stop `dotnet run` first — the built .exe is locked on Windows)
dotnet test backend.Tests/PasswordManager.Tests.csproj

# Frontend
cd frontend && npm test

# KDF benchmarks (research part)
dotnet run --project backend.Benchmarks -c Release
```

---

## Security model

**What a server / database compromise does *not* reveal:** the master password,
the Master Key, the Symmetric Key, or the plaintext of any vault entry (service
name, username, password, notes) — everything is encrypted client-side. The
stored auth hash is itself hashed again (salted PBKDF2), so it cannot be replayed
against `/login`.

**Hardening in place:** per-IP rate limiting on `/login` and `/register`;
constant-time auth-hash verification with a dummy-hash path for unknown accounts;
security response headers + HSTS (non-dev); fail-fast validation of the JWT
signing configuration; payload format and size limits.

**Known limitations** (some are deliberate scope decisions for a thesis):

- The JWT is kept in `localStorage`, so an XSS bug would expose the session.
- `/register` returns `409` for an already-registered email, which allows user
  enumeration by that route.
- No MFA, and no master-password recovery — the latter is inherent to the
  zero-knowledge design.
- The email is used as the Argon2id salt: unique per user, but low-entropy and
  enumerable; the cost of Argon2id is the mitigation.

---

## Thesis

*Design and implementation of a password manager with a comparative analysis of
key-derivation algorithms* — engineering thesis, University of Wrocław.
