import type { ProjectInfo, Scan, ScanListItem, Settings, TrendPoint, UploadFile } from "./types";

export class ApiError extends Error {
  constructor(message: string, public status: number) {
    super(message);
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let resp: Response;
  try {
    resp = await fetch(path, { headers: { "Content-Type": "application/json" }, ...init });
  } catch {
    throw new ApiError("unreachable", 0);
  }
  if (!resp.ok) {
    let detail = resp.statusText;
    try {
      const body = await resp.json();
      detail = typeof body.detail === "string" ? body.detail : JSON.stringify(body.detail);
    } catch {
      /* non-JSON error body */
    }
    throw new ApiError(detail, resp.status);
  }
  return resp.json() as Promise<T>;
}

export const api = {
  health: () => request<{ status: string; version: string; database: string }>("/api/health"),
  projects: () => request<ProjectInfo[]>("/api/projects"),
  trends: (project: string) => request<TrendPoint[]>(`/api/trends?project=${encodeURIComponent(project)}`),
  getSettings: () => request<Settings>("/api/settings"),
  saveSettings: (s: Partial<Settings>) => request<Settings>("/api/settings", { method: "PUT", body: JSON.stringify(s) }),
  scan: (project: string, files: UploadFile[]) =>
    request<Scan>("/api/scan", {
      method: "POST",
      body: JSON.stringify({ project, files: files.map(({ name, content, encoding }) => ({ name, content, encoding })), save: true }),
    }),
  listScans: () => request<ScanListItem[]>("/api/scans"),
  getScan: (id: string) => request<Scan>(`/api/scans/${encodeURIComponent(id)}`),
  deleteScan: (id: string) => request<unknown>(`/api/scans/${encodeURIComponent(id)}`, { method: "DELETE" }),
  sbom: (id: string) => request<unknown>(`/api/scans/${encodeURIComponent(id)}/sbom`),
  sarif: (id: string, lang: string) => request<unknown>(`/api/scans/${encodeURIComponent(id)}/sarif?lang=${lang}`),
};
