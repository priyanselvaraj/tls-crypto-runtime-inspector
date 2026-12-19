import type { TlsInspection } from "./types";

const API_BASE = import.meta.env.VITE_API_BASE_URL ?? "";

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    headers: { "Content-Type": "application/json", ...init?.headers },
    ...init,
  });
  if (!res.ok) {
    const text = await res.text().catch(() => "");
    throw new Error(`${res.status} ${res.statusText}${text ? `: ${text}` : ""}`);
  }
  return (await res.json()) as T;
}

export const tlsApi = {
  probe: (host: string, port: number, environmentName: string) =>
    request<TlsInspection>("/api/v1/tls/probe", {
      method: "POST",
      body: JSON.stringify({ host, port, environmentName }),
    }),
  inspectK8s: (yamlContent: string, environmentName: string, name?: string) =>
    request<TlsInspection>("/api/v1/tls/inspect-k8s", {
      method: "POST",
      body: JSON.stringify({ yamlContent, environmentName, name: name || null }),
    }),
  listInspections: (environmentName?: string) => {
    const q = environmentName ? `?environmentName=${encodeURIComponent(environmentName)}` : "";
    return request<TlsInspection[]>(`/api/v1/tls/inspections${q}`);
  },
};
