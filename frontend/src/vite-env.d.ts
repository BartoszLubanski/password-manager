/// <reference types="vite/client" />

interface ImportMetaEnv {
  /** Base URL of the backend API. Must be https:// in production. */
  readonly VITE_API_URL?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
