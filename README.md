# Password Manager

[![CI](https://github.com/BartoszLubanski/password-manager/actions/workflows/ci.yml/badge.svg)](https://github.com/BartoszLubanski/password-manager/actions/workflows/ci.yml)

A web password manager built on the zero-knowledge model, modelled on Bitwarden's
architecture. Keys are derived and entries are encrypted in the browser, so the
server only stores ciphertext. It never receives the master password or any key
that could decrypt the vault.

The project is part of my engineering thesis at the University of Wrocław:
*Design and implementation of a password manager with a comparative analysis of
key derivation algorithms*. Besides the app, the thesis compares PBKDF2, bcrypt
and Argon2id and describes security tests of the running application.

## Features

- registration and login without sending the master password to the server
- vault entries (service name, username, password, notes) encrypted as a whole
  with AES-256-GCM
- adding, viewing, editing and deleting entries
- copying a password to the clipboard, cleared automatically after 20 seconds
- vault keys kept in memory only, so refreshing the page locks the vault

## How it works

Three values are derived from the master password:

| Value | Derived from | Used for | Where it lives |
|---|---|---|---|
| Master Key | `Argon2id(master password, salt = email)` | encrypting the Symmetric Key | browser memory only |
| Auth Hash | `Argon2id(Master Key, salt = email + ":auth")` | proving to the server that the user knows the password | sent to the server, hashed again there |
| Symmetric Key | random 256 bits, generated once per user | encrypting vault entries | browser memory; the server stores it only encrypted with the Master Key |

Argon2id runs with p = 1, m = 64 MiB and t = 3. Thanks to the separate Symmetric
Key, changing the master password would only require re-encrypting one key
instead of every entry.

```mermaid
flowchart TD
    subgraph browser [Browser: the master password and keys never leave it]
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

    subgraph server [Server and database]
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
    S->>S: hash authHash again (PBKDF2-SHA256, random salt)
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
    B->>B: derive Master Key and Auth Hash again
    B->>S: POST /login { email, authHash }
    S->>S: compare authHash with the stored PBKDF2 hash (constant time)
    S-->>B: 200 { encryptedSymmetricKey, iv, JWT }
    B->>B: decrypt the Symmetric Key with the Master Key
    B->>S: GET /vault (Authorization: Bearer <JWT>)
    S-->>B: encrypted vault items
    B->>B: decrypt each item with the Symmetric Key
```

## Tech stack

| Part | Technology |
|---|---|
| Backend | ASP.NET Core minimal API (.NET 10), Entity Framework Core |
| Frontend | React 19, TypeScript, Vite |
| Database | PostgreSQL 16 (Docker) |
| Client-side crypto | Argon2id from [`hash-wasm`](https://github.com/Daninet/hash-wasm), AES-256-GCM from the Web Crypto API |
| Authentication | JWT (HS256), valid for 60 minutes |
| Tests | xUnit (backend), Vitest (frontend), GitHub Actions |
| Benchmarks | BenchmarkDotNet |

## Repository layout

```
backend/              ASP.NET Core API, all endpoints in Program.cs
  Data/               EF Core DbContext
  Models/             entities and request DTOs
  Security/           AuthHashHasher, server-side hashing of the auth hash
  Validation/         InputLimits, payload format and size checks
  Migrations/
backend.Tests/        xUnit tests (in-memory EF, no database needed)
backend.Benchmarks/   BenchmarkDotNet: PBKDF2, bcrypt and Argon2id
frontend/
  src/crypto.ts       key derivation and encryption
  src/api.ts          API client
  src/App.tsx         user interface
docker-compose.yml    PostgreSQL only
```

## API

| Method | Route | Token | Purpose |
|---|---|---|---|
| `GET` | `/health` | no | health check |
| `POST` | `/register` | no | create an account (limit: 3 requests per minute per IP) |
| `POST` | `/login` | no | verify the auth hash, return the encrypted key and a JWT (limit: 5 per minute per IP) |
| `GET` | `/me` | yes | user id and email from the token |
| `POST` | `/vault` | yes | add an encrypted entry |
| `GET` | `/vault` | yes | list the caller's entries |
| `PUT` | `/vault/{id}` | yes | replace an entry (owner only) |
| `DELETE` | `/vault/{id}` | yes | delete an entry (owner only) |

The user id always comes from the verified token, never from the request body.
Editing or deleting another user's entry returns `403`.

## Running locally

Requirements: .NET 10 SDK, Node.js 22 or newer, Docker and the EF Core CLI
(`dotnet tool install --global dotnet-ef`).

### 1. Database

```bash
docker compose up -d
```

This starts PostgreSQL 16 on `localhost:5432` (user `postgres`, password
`devpassword123`, database `passwordmanager`). These are development-only
credentials.

### 2. Backend

```bash
cp backend/appsettings.Development.json.example backend/appsettings.Development.json
dotnet ef database update --project backend
dotnet run --project backend
```

The API runs on `http://localhost:5016`. `appsettings.Development.json` is not
tracked by git. The example file contains a development `Jwt:Secret`; in
production the secret has to be set in the `Jwt__Secret` environment variable,
otherwise the app will not start.

### 3. Frontend

```bash
cd frontend
npm install
npm run dev
```

The app runs on `http://localhost:5173`. To use a different API address, create
`frontend/.env` with `VITE_API_URL=https://your-api` (the default is
`http://localhost:5016`).

## Tests

```bash
# Backend (on Windows, stop `dotnet run` first, because it locks the built files)
dotnet test backend.Tests/PasswordManager.Tests.csproj

# Frontend
cd frontend && npm test

# Benchmarks
dotnet run --project backend.Benchmarks -c Release
```

GitHub Actions builds and tests the backend and the frontend on every push to
`main` and on pull requests.

## Research results

I compared PBKDF2-HMAC-SHA256, bcrypt and Argon2id on one PC (Intel Core Ultra 9
285K, NVIDIA RTX 5080). For each configuration I measured how long one key
derivation takes for the user (.NET with BenchmarkDotNet, and Chrome) and how many
guesses per second an attacker gets on the GPU (Hashcat 7.1.2, CUDA).

| Configuration | .NET [ms] | Chrome [ms] | Hashcat [H/s] |
|---|---:|---:|---:|
| PBKDF2, 600,000 iterations | 41.27 | 60.9 | 9,393 |
| bcrypt, cost 12 | 162.92 | 155.9 | 1,081 |
| Argon2id, p = 1, m = 64 MiB, t = 3 (used in the app) | 160.20 | 118.4 | 1,024 |

Because the configurations take different amounts of time, I also compared them
at equal user-side cost: how many passwords the GPU checks in the time the browser
needs for one derivation. With the app's settings, Argon2id gives the attacker
about 4.7 times fewer guesses than PBKDF2 at 600,000 iterations and about 1.4
times fewer than bcrypt with cost 12. All eleven configurations and the method
are described in the thesis.

## Security tests

I tested the running application locally, on test accounts and a separate test
database:

- an OWASP ZAP 2.17.0 scan of the API based on its OpenAPI description, with no
  alerts and no 5xx responses
- access to another user's entries (IDOR): editing and deleting were rejected
  with `403`
- SQL injection attempts on `/login` and `/register`: rejected or stored as
  plain text, with the database unchanged
- Wireshark capture of the traffic, in which neither the master password nor
  the entry's password and service name appeared
- the rate limit on `/login` and `/register`, which returned `429` after the
  limit was reached
- a simulated database leak: the stored value cannot be used to log in, and
  entries cannot be decrypted without the master password

## Security model and limitations

A leaked database does not reveal the master password, the keys or the content of
any entry. The stored auth hash is hashed again with salted PBKDF2, so it cannot
be replayed against `/login`. The server also compares hashes in constant time,
checks a dummy hash for unknown accounts, sends security headers (with HSTS
outside development) and limits the size and format of requests.

Known limitations, some of them deliberate for the scope of the thesis:

- The JWT is stored in `localStorage`, so an XSS bug would expose the session.
- `/register` returns `409` for an email that is already registered, which
  reveals whether an account exists.
- There is no two-factor authentication and no master password recovery. The
  latter follows from the zero-knowledge design.
- The email is the Argon2id salt. It is unique per user but predictable, so a
  weak master password is the main risk after a leak.
- The app was tested only locally, without TLS.
