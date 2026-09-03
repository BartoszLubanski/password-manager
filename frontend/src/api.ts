// Set VITE_API_URL in .env per environment. In production it MUST be an https://
// origin — the auth token and encrypted payloads travel over this URL.
const API_BASE_URL = import.meta.env.VITE_API_URL ?? "http://localhost:5016";

export interface HealthResponse {
  status: string;
}

export async function getHealth(): Promise<HealthResponse> {
  const response = await fetch(`${API_BASE_URL}/health`);
  if (!response.ok) {
    throw new Error(`Backend error: ${response.status}`);
  }
  return response.json();
}

export interface RegisterRequest {
  email: string;
  authHash: string;
  encryptedSymmetricKey: string;
  iv: string;
}

export interface RegisterResponse {
  id: string;
  email: string;
}

export async function register(data: RegisterRequest): Promise<RegisterResponse> {
  const response = await fetch(`${API_BASE_URL}/register`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(data),
  });

  if (response.status === 409) {
    throw new Error("An account with this email already exists.");
  }

  if (!response.ok) {
    throw new Error(`Registration failed: ${response.status}`);
  }

  return response.json();
}

export interface LoginRequest {
  email: string;
  authHash: string;
}

export interface LoginResponse {
  encryptedSymmetricKey: string;
  iv: string;
  token: string;
}

export async function login(data: LoginRequest): Promise<LoginResponse> {
  const response = await fetch(`${API_BASE_URL}/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(data),
  });

  if (response.status === 401) {
    throw new Error("Invalid email or password.");
  }

  if (!response.ok) {
    throw new Error(`Login failed: ${response.status}`);
  }

  return response.json();
}

const TOKEN_STORAGE_KEY = "auth_token";

export function saveToken(token: string): void {
  localStorage.setItem(TOKEN_STORAGE_KEY, token);
}

export function getToken(): string | null {
  return localStorage.getItem(TOKEN_STORAGE_KEY);
}

export function clearToken(): void {
  localStorage.removeItem(TOKEN_STORAGE_KEY);
}

export interface MeResponse {
  userId: string;
  email: string;
}

export async function getMe(): Promise<MeResponse> {
  const token = getToken();

  if (!token) {
    throw new Error("No token found. Please log in first.");
  }

  const response = await fetch(`${API_BASE_URL}/me`, {
    method: "GET",
    headers: {
      Authorization: `Bearer ${token}`,
    },
  });

  if (response.status === 401) {
    throw new Error("Session expired or invalid. Please log in again.");
  }

  if (!response.ok) {
    throw new Error(`Request failed: ${response.status}`);
  }

  return response.json();
}

export interface CreateVaultItemRequest {
  encryptedData: string;
  iv: string;
}

export interface VaultItemResponse {
  id: string;
}

export async function createVaultItem(
  data: CreateVaultItemRequest
): Promise<VaultItemResponse> {
  const token = getToken();

  if (!token) {
    throw new Error("Not logged in.");
  }

  const response = await fetch(`${API_BASE_URL}/vault`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${token}`,
    },
    body: JSON.stringify(data),
  });

  if (response.status === 401) {
    throw new Error("Session expired. Please log in again.");
  }

  if (!response.ok) {
    throw new Error(`Failed to create vault item: ${response.status}`);
  }

  return response.json();
}

export interface EncryptedVaultItem {
  id: string;
  encryptedData: string;
  iv: string;
  createdAt: string;
  updatedAt: string;
}

export async function getVaultItems(): Promise<EncryptedVaultItem[]> {
  const token = getToken();

  if (!token) {
    throw new Error("Not logged in.");
  }

  const response = await fetch(`${API_BASE_URL}/vault`, {
    method: "GET",
    headers: {
      Authorization: `Bearer ${token}`,
    },
  });

  if (response.status === 401) {
    throw new Error("Session expired. Please log in again.");
  }

  if (!response.ok) {
    throw new Error(`Failed to fetch vault items: ${response.status}`);
  }

  return response.json();
}

export async function deleteVaultItem(id: string): Promise<void> {
  const token = getToken();

  if (!token) {
    throw new Error("Not logged in.");
  }

  const response = await fetch(`${API_BASE_URL}/vault/${id}`, {
    method: "DELETE",
    headers: {
      Authorization: `Bearer ${token}`,
    },
  });

  if (response.status === 401) {
    throw new Error("Session expired. Please log in again.");
  }

  if (response.status === 404) {
    throw new Error("Vault item not found.");
  }

  if (!response.ok) {
    throw new Error(`Failed to delete vault item: ${response.status}`);
  }
}

export interface UpdateVaultItemRequest {
  encryptedData: string;
  iv: string;
}

export async function updateVaultItem(
  id: string,
  data: UpdateVaultItemRequest
): Promise<{ id: string; updatedAt: string }> {
  const token = getToken();

  if (!token) {
    throw new Error("Not logged in.");
  }

  const response = await fetch(`${API_BASE_URL}/vault/${id}`, {
    method: "PUT",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${token}`,
    },
    body: JSON.stringify(data),
  });

  if (response.status === 401) {
    throw new Error("Session expired. Please log in again.");
  }

  if (response.status === 404) {
    throw new Error("Vault item not found.");
  }

  if (!response.ok) {
    throw new Error(`Failed to update vault item: ${response.status}`);
  }

  return response.json();
}