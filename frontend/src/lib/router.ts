import { useEffect, useState } from "react";

export type Route =
  | { name: "dashboard" }
  | { name: "files"; root?: number; path?: string }
  | { name: "view"; root: number; path: string }
  | { name: "recovery" }
  | { name: "security" };

export function parseHash(hash: string): Route {
  const raw = hash.replace(/^#\/?/, "");
  const [head, ...rest] = raw.split("/");
  switch (head) {
    case "files": {
      if (rest.length === 0) return { name: "files" };
      const root = Number.parseInt(rest[0], 10);
      if (!Number.isFinite(root)) return { name: "files" };
      let path = "";
      try {
        path = rest
          .slice(1)
          .map((s) => decodeURIComponent(s))
          .join("/")
          .replace(/^\/+|\/+$/g, "");
      } catch {
        path = "";
      }
      return { name: "files", root, path };
    }
    case "view": {
      const root = Number.parseInt(rest[0] ?? "", 10);
      let path = "";
      try {
        path = decodeURIComponent(rest.slice(1).join("/"));
      } catch {
        path = "";
      }
      if (Number.isFinite(root) && path) return { name: "view", root, path };
      return { name: "files" };
    }
    case "recovery":
      return { name: "recovery" };
    case "security":
      return { name: "security" };
    default:
      return { name: "dashboard" };
  }
}

export function navigate(hash: string): void {
  const next = hash.startsWith("#") ? hash : `#${hash}`;
  if (window.location.hash === next) {
    window.dispatchEvent(new HashChangeEvent("hashchange"));
  } else {
    window.location.hash = next;
  }
}

export function filesHash(root: number, path: string): string {
  const clean = path.replace(/^\/+|\/+$/g, "");
  if (!clean) return `#/files/${root}`;
  return `#/files/${root}/${clean.split("/").map(encodeURIComponent).join("/")}`;
}

export function viewHash(root: number, path: string): string {
  return `#/view/${root}/${encodeURIComponent(path)}`;
}

export function useRoute(): Route {
  const [route, setRoute] = useState<Route>(() => parseHash(window.location.hash));
  useEffect(() => {
    const onChange = () => setRoute(parseHash(window.location.hash));
    window.addEventListener("hashchange", onChange);
    return () => window.removeEventListener("hashchange", onChange);
  }, []);
  return route;
}
