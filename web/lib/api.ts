import { cookies } from "next/headers";

/** Server-side only: the tenant key lives in an httpOnly cookie and never reaches browser JavaScript. */
export const SESSION_COOKIE = "sn_session";
const API_URL = process.env.SECURENETES_API_URL ?? "http://127.0.0.1:8000";

export type Repo = { full_name: string; holes: number | null; critical_high: number | null; queued: number };
export type Report = { sha: string; total: number; critical_high: number; fixable: number; created_at: number; body: string };

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

async function call<T>(path: string): Promise<T> {
  const key = (await cookies()).get(SESSION_COOKIE)?.value;
  if (!key) throw new ApiError(401, "not signed in");
  const res = await fetch(`${API_URL}${path}`, {
    headers: { Authorization: `Bearer ${key}` },
    cache: "no-store",
  });
  if (!res.ok) throw new ApiError(res.status, `API ${res.status}`);
  return (await res.json()) as T;
}

export const api = {
  repos: () => call<{ repos: Repo[] }>("/v1/repos"),
  reports: (owner: string, name: string) =>
    call<{ reports: Report[] }>(`/v1/repos/${encodeURIComponent(owner)}/${encodeURIComponent(name)}/reports`),
  installUrl: () => call<{ url: string }>("/v1/github/install-url"),
};

export async function verifyKey(key: string): Promise<boolean> {
  if (!/^snk_[A-Za-z0-9_-]{20,}$/.test(key)) return false;
  const res = await fetch(`${API_URL}/v1/repos`, { headers: { Authorization: `Bearer ${key}` }, cache: "no-store" });
  return res.ok;
}
