# Frontend

React 19 + TypeScript + Vite. All client-side key derivation and encryption lives
in `src/crypto.ts`.

See the [root README](../README.md) for architecture, the zero-knowledge model,
and how to run the full stack.

```bash
npm install
npm run dev      # http://localhost:5173
npm test         # Vitest
npm run build    # tsc -b && vite build
```

Set `VITE_API_URL` in `.env` to point at a non-default API (see `.env.example`).
