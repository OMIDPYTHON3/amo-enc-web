// Typed client for the amo-enc-web HTTP API.
// Every mutating request carries the `X-Requested-With: amo-enc-web` header
// required by the server's CSRF protection.

export type AuthStatus = {
  configured: boolean;
  authenticated: boolean;
  locked: boolean;
  username: string;
};

export type RootInfo = { index: number; name: string; path: string };

export type AlgorithmInfo = {
  id: string;
  name: string;
  nonce_len: number;
  tag_len: number;
  description: string;
};

export type SettingsResponse = {
  algorithm: string;
  algorithms: AlgorithmInfo[];
};

export type Entry = {
  rel: string;
  name: string;
  is_dir: boolean;
  size: number;
  mime: string;
  kind: "directory" | "plain" | "encrypted" | "incomplete" | "symlink" | string;
  original_name: string | null;
  modified: number;
  encrypted: boolean;
};

export type Listing = {
  root: number;
  root_name: string;
  parent: string;
  rel: string;
  entries: Entry[];
};

export type Activity = {
  id: number;
  ts: number;
  kind: string;
  message: string;
  path: string;
};

export type LiveStats = {
  total: number;
  encrypted: number;
  plain: number;
  incomplete: number;
  encrypted_bytes: number;
  plain_bytes: number;
  total_bytes: number;
};

export type StatsResponse = {
  stats: LiveStats;
  unlocked: boolean;
  roots: RootInfo[];
};

export type Job = {
  id: string;
  kind: "encrypt" | "decrypt" | string;
  status: "running" | "finished" | "cancelled" | string;
  done: number;
  total: number;
  current: string;
  errors: string[];
  succeeded: number;
  failed: number;
};

export type Leftover = {
  root: number;
  path: string;
  name: string;
  size: number;
  modified: number;
  kind: string;
  target: string;
};

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

const CSRF_HEADERS = { "X-Requested-With": "amo-enc-web" };

async function parseError(res: Response): Promise<ApiError> {
  let message = res.statusText || `Request failed (${res.status})`;
  try {
    const data = await res.json();
    if (data && typeof data.error === "string") message = data.error;
  } catch {
    // not JSON; keep status text
  }
  return new ApiError(res.status, message);
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const method = (init.method ?? "GET").toUpperCase();
  const headers = new Headers(init.headers);
  if (method !== "GET" && method !== "HEAD") {
    headers.set("X-Requested-With", CSRF_HEADERS["X-Requested-With"]);
  }
  if (init.body && !(init.body instanceof FormData) && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  let res: Response;
  try {
    res = await fetch(path, { ...init, method, headers, credentials: "same-origin", cache: "no-store" });
  } catch {
    throw new ApiError(0, "Cannot reach the server. Is amo-enc-web still running?");
  }
  if (!res.ok) {
    const err = await parseError(res);
    if (res.status === 401 && !path.startsWith("/api/auth/")) {
      window.dispatchEvent(new CustomEvent("amo:unauthorized"));
    }
    throw err;
  }
  if (res.status === 204) return undefined as T;
  return (await res.json()) as T;
}

function encPath(rel: string): string {
  return rel
    .split("/")
    .filter((s) => s.length > 0)
    .map(encodeURIComponent)
    .join("/");
}

export function mediaUrl(root: number, rel: string): string {
  return `/api/media/${root}/${encPath(rel)}`;
}

export function downloadUrl(root: number, rel: string): string {
  return `/api/download/${root}/${encPath(rel)}`;
}

export type UploadHandle = { promise: Promise<void>; abort: () => void };

export const api = {
  authStatus: () => request<AuthStatus>("/api/auth/status"),

  login: (username: string, password: string) =>
    request<{ ok: boolean; locked: boolean }>("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    }),

  logout: () => request<{ ok: boolean }>("/api/auth/logout", { method: "POST" }),
  lock: () => request<{ ok: boolean }>("/api/auth/lock", { method: "POST" }),
  unlock: (password: string) =>
    request<{ ok: boolean }>("/api/auth/unlock", { method: "POST", body: JSON.stringify({ password }) }),

  roots: () => request<RootInfo[]>("/api/roots"),
  list: (root: number, path: string) =>
    request<Listing>(`/api/list?root=${root}&path=${encodeURIComponent(path)}`),

  settings: () => request<SettingsResponse>("/api/settings"),
  updateSettings: (algorithm: string) =>
    request<SettingsResponse>("/api/settings", {
      method: "POST",
      body: JSON.stringify({ algorithm }),
    }),

  mkdir: (root: number, path: string) =>
    request<{ ok: boolean; path: string }>("/api/mkdir", { method: "POST", body: JSON.stringify({ root, path }) }),

  rename: (root: number, path: string, new_name: string) =>
    request<{ ok: boolean; path: string }>("/api/rename", {
      method: "POST",
      body: JSON.stringify({ root, path, new_name }),
    }),

  remove: (root: number, path: string) =>
    request<{ ok: boolean }>("/api/delete", { method: "POST", body: JSON.stringify({ root, path }) }),

  startJob: (kind: "encrypt" | "decrypt", root: number, paths: string[]) =>
    request<{ job: string; total: number }>("/api/jobs", {
      method: "POST",
      body: JSON.stringify({ kind, root, paths }),
    }),

  job: (id: string) => request<Job>(`/api/jobs/${encodeURIComponent(id)}`),
  cancelJob: (id: string) => request<{ ok: boolean }>(`/api/jobs/${encodeURIComponent(id)}/cancel`, { method: "POST" }),

  stats: () => request<StatsResponse>("/api/stats"),
  activity: (limit = 30) => request<Activity[]>(`/api/activity?limit=${limit}`),

  recovery: () => request<Leftover[]>("/api/recovery"),
  cleanup: (root: number, paths?: string[]) =>
    request<{ ok: boolean; removed: number }>("/api/recovery/cleanup", {
      method: "POST",
      body: JSON.stringify({ root, paths: paths ?? null }),
    }),

  /** Upload one file into `dirRel`, reporting progress. */
  uploadFile: (root: number, dirRel: string, file: File, onProgress: (loaded: number, total: number) => void): UploadHandle => {
    const xhr = new XMLHttpRequest();
    const promise = new Promise<void>((resolve, reject) => {
      const url = `/api/upload?root=${root}&path=${encodeURIComponent(dirRel)}`;
      xhr.open("POST", url);
      xhr.withCredentials = true;
      xhr.setRequestHeader("X-Requested-With", "amo-enc-web");
      xhr.responseType = "text";
      xhr.upload.onprogress = (ev) => {
        if (ev.lengthComputable) onProgress(ev.loaded, ev.total);
      };
      xhr.onload = () => {
        if (xhr.status >= 200 && xhr.status < 300) {
          onProgress(file.size, file.size);
          resolve();
          return;
        }
        let msg = `Upload failed (${xhr.status})`;
        try {
          const data = JSON.parse(xhr.responseText);
          if (data && typeof data.error === "string") msg = data.error;
        } catch {
          // ignore
        }
        reject(new ApiError(xhr.status, msg));
      };
      xhr.onerror = () => reject(new ApiError(0, "Network error during upload"));
      xhr.onabort = () => reject(new ApiError(0, "Upload cancelled"));
      const form = new FormData();
      form.append("file", file, file.name);
      xhr.send(form);
    });
    return { promise, abort: () => xhr.abort() };
  },
};
