import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import {
  FolderLock,
  LayoutDashboard,
  LifeBuoy,
  Loader2,
  Lock,
  LogOut,
  Menu,
  ShieldCheck,
  X,
} from "lucide-react";
import { api, ApiError, type AuthStatus } from "@/lib/api";
import { filesHash, navigate, useRoute, type Route } from "@/lib/router";
import { cn } from "@/lib/utils";
import { LoginScreen, UnlockScreen } from "@/pages/Auth";
import { Dashboard } from "@/pages/Dashboard";
import { FilesPage } from "@/pages/Files";
import { RecoveryPage } from "@/pages/Recovery";
import { SecurityPage } from "@/pages/Security";
import { ViewerPage } from "@/pages/Viewer";
import { Toaster } from "@/components/ui/sonner";
import { Button } from "@/components/ui/button";

type NavItem = { name: Route["name"] | "files"; label: string; icon: typeof LayoutDashboard; href: string; match: string[] };

const NAV: NavItem[] = [
  { name: "dashboard", label: "Dashboard", icon: LayoutDashboard, href: "#/dashboard", match: ["dashboard"] },
  { name: "files", label: "Files", icon: FolderLock, href: "#/files", match: ["files", "view"] },
  { name: "recovery", label: "Recovery", icon: LifeBuoy, href: "#/recovery", match: ["recovery"] },
  { name: "security", label: "Security", icon: ShieldCheck, href: "#/security", match: ["security"] },
];

function Brand() {
  return (
    <a href="#/dashboard" className="flex min-h-11 items-center gap-3 rounded-xl px-2 py-1.5 outline-none focus-visible:ring-2 focus-visible:ring-brand/50">
      <div className="grid size-9 place-items-center rounded-xl bg-gradient-to-br from-brand to-emerald-600 text-brand-foreground shadow-glow">
        <ShieldCheck className="size-5" strokeWidth={2.2} />
      </div>
      <div className="leading-tight">
        <div className="text-[15px] font-semibold tracking-tight">
          amo<span className="text-brand">·</span>enc
        </div>
        <div className="text-[11px] uppercase tracking-[0.16em] text-muted-foreground">Encrypted files</div>
      </div>
    </a>
  );
}

function SidebarContent({
  status,
  route,
  onLock,
  onLogout,
  locking,
}: {
  status: AuthStatus;
  route: Route;
  onLock: () => void;
  onLogout: () => void;
  locking: boolean;
}) {
  return (
    <div className="flex min-h-full flex-col">
      <div className="px-4 pb-4 pt-5">
        <Brand />
      </div>

      <div className="px-3">
        <div className="mb-2 px-3 text-[10px] font-semibold uppercase tracking-[0.18em] text-muted-foreground/70">Workspace</div>
        <nav className="space-y-0.5">
          {NAV.map((item) => {
            const active = item.match.includes(route.name);
            const Icon = item.icon;
            return (
              <a
                key={item.label}
                href={item.href}
                className={cn(
                  "group flex min-h-11 items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium outline-none transition-colors focus-visible:ring-2 focus-visible:ring-brand/50 lg:min-h-0 lg:py-2",
                  active ? "bg-sidebar-accent text-sidebar-accent-foreground" : "text-muted-foreground hover:bg-white/[0.04] hover:text-foreground",
                )}
              >
                <Icon className={cn("size-[18px] shrink-0", active ? "text-brand" : "text-muted-foreground/80 group-hover:text-foreground")} />
                {item.label}
                {active && <span className="ml-auto size-1.5 rounded-full bg-brand shadow-[0_0_8px_var(--brand)]" />}
              </a>
            );
          })}
        </nav>
      </div>

      <div className="mt-auto space-y-3 p-4">
        <div className="rounded-xl border border-brand/20 bg-gradient-to-b from-brand/10 to-transparent p-3.5">
          <div className="flex items-center gap-2 text-sm font-medium">
            <span className="relative flex size-2">
              <span className="absolute inline-flex size-full animate-ping rounded-full bg-brand opacity-60" />
              <span className="relative inline-flex size-2 rounded-full bg-brand" />
            </span>
            Vault unlocked
          </div>
          <p className="mt-1.5 text-xs leading-relaxed text-muted-foreground">Master key is held in memory only. Lock it when you step away.</p>
          <Button variant="outline" size="sm" className="mt-3 w-full border-white/10 bg-black/20" onClick={onLock} disabled={locking}>
            {locking ? <Loader2 className="size-3.5 animate-spin" /> : <Lock className="size-3.5" />}
            Lock vault
          </Button>
        </div>

        <div className="flex items-center gap-2.5 rounded-xl border border-white/5 bg-black/20 px-3 py-2">
          <div className="grid size-8 shrink-0 place-items-center rounded-full bg-white/10 text-xs font-semibold uppercase">{status.username.slice(0, 2)}</div>
          <div className="min-w-0 flex-1 leading-tight">
            <div className="truncate text-sm font-medium">{status.username}</div>
            <div className="text-[11px] text-muted-foreground">Administrator</div>
          </div>
          <button
            type="button"
            onClick={onLogout}
            title="Sign out"
            aria-label="Sign out"
            className="grid size-11 shrink-0 place-items-center rounded-lg text-muted-foreground transition-colors hover:bg-white/5 hover:text-foreground lg:size-8"
          >
            <LogOut className="size-4" />
          </button>
        </div>
      </div>
    </div>
  );
}

function Shell({
  status,
  onStatusChange,
}: {
  status: AuthStatus;
  onStatusChange: () => Promise<void> | void;
}) {
  const route = useRoute();
  const [mobileOpen, setMobileOpen] = useState(false);
  const [locking, setLocking] = useState(false);
  const drawerRef = useRef<HTMLElement | null>(null);
  const mainRef = useRef<HTMLElement | null>(null);
  const restoreFocus = useRef(true);

  useEffect(() => {
    // A navigation from inside the drawer should not pull focus back to the
    // menu trigger once the new page is showing.
    restoreFocus.current = false;
    setMobileOpen(false);
  }, [route]);

  // While the mobile drawer is open: lock background scrolling, move focus
  // into the drawer, keep Tab inside it and close on Escape.
  useEffect(() => {
    if (!mobileOpen) return;
    restoreFocus.current = true;
    const drawer = drawerRef.current;
    const main = mainRef.current;
    const previousOverflow = main?.style.overflow ?? "";
    const previousFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    document.body.style.overflow = "hidden";
    if (main) main.style.overflow = "hidden";

    const focusables = () =>
      drawer
        ? Array.from(
            drawer.querySelectorAll<HTMLElement>(
              'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
            ),
          ).filter((el) => el.getClientRects().length > 0)
        : [];
    const frame = window.requestAnimationFrame(() => {
      focusables()[0]?.focus();
    });
    function onKeyDown(ev: KeyboardEvent) {
      if (ev.key === "Escape") {
        ev.preventDefault();
        setMobileOpen(false);
        return;
      }
      if (ev.key !== "Tab") return;
      const items = focusables();
      if (items.length === 0) {
        ev.preventDefault();
        return;
      }
      const first = items[0];
      const last = items[items.length - 1];
      const active = document.activeElement;
      const inside = active instanceof Node && drawer?.contains(active);
      if (ev.shiftKey) {
        if (!inside || active === first) {
          ev.preventDefault();
          last.focus();
        }
      } else if (!inside || active === last) {
        ev.preventDefault();
        first.focus();
      }
    }
    document.addEventListener("keydown", onKeyDown);
    return () => {
      window.cancelAnimationFrame(frame);
      document.removeEventListener("keydown", onKeyDown);
      document.body.style.overflow = "";
      if (main) main.style.overflow = previousOverflow;
      if (restoreFocus.current) previousFocus?.focus();
      restoreFocus.current = true;
    };
  }, [mobileOpen]);

  const lock = useCallback(async () => {
    setLocking(true);
    try {
      await api.lock();
      await onStatusChange();
    } finally {
      setLocking(false);
    }
  }, [onStatusChange]);

  const logout = useCallback(async () => {
    try {
      await api.logout();
    } finally {
      await onStatusChange();
    }
  }, [onStatusChange]);

  let page: ReactNode;
  switch (route.name) {
    case "dashboard":
      page = <Dashboard />;
      break;
    case "files":
      page = <FilesPage root={route.root} path={route.path ?? ""} />;
      break;
    case "view":
      page = <ViewerPage root={route.root} path={route.path} />;
      break;
    case "recovery":
      page = <RecoveryPage />;
      break;
    case "security":
      page = <SecurityPage status={status} onLock={lock} locking={locking} />;
      break;
    default:
      page = <Dashboard />;
  }

  return (
    <div className="flex h-dvh overflow-hidden bg-background text-foreground">
      {/* Desktop sidebar */}
      <aside className="hidden w-[264px] shrink-0 overflow-y-auto border-r border-sidebar-border bg-sidebar lg:block">
        <SidebarContent status={status} route={route} onLock={() => void lock()} onLogout={() => void logout()} locking={locking} />
      </aside>

      {/* Mobile drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden">
          <div className="absolute inset-0 bg-black/70 backdrop-blur-sm" onClick={() => setMobileOpen(false)} aria-hidden="true" />
          <aside
            ref={drawerRef}
            id="mobile-navigation"
            role="dialog"
            aria-modal="true"
            aria-label="Navigation"
            className="absolute inset-y-0 left-0 flex h-full w-[min(280px,calc(100vw-3rem))] flex-col overflow-hidden border-r border-sidebar-border bg-sidebar shadow-2xl animate-in slide-in-from-left duration-200"
          >
            <button
              type="button"
              onClick={() => setMobileOpen(false)}
              className="absolute right-2 top-[max(0.5rem,env(safe-area-inset-top))] z-10 grid size-11 place-items-center rounded-lg text-muted-foreground hover:bg-white/5 hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/50"
              aria-label="Close navigation"
            >
              <X className="size-5" />
            </button>
            <div className="h-full min-h-0 overflow-y-auto overscroll-contain pb-[env(safe-area-inset-bottom)] pt-[env(safe-area-inset-top)]">
              <SidebarContent status={status} route={route} onLock={() => void lock()} onLogout={() => void logout()} locking={locking} />
            </div>
          </aside>
        </div>
      )}

      <div className="flex min-w-0 flex-1 flex-col">
        {/* Mobile top bar */}
        <header className="flex h-[calc(3.5rem+env(safe-area-inset-top))] shrink-0 items-center gap-2 border-b border-white/5 bg-background/80 px-3 pt-[env(safe-area-inset-top)] backdrop-blur sm:gap-3 sm:px-4 lg:hidden">
          <button
            type="button"
            onClick={() => setMobileOpen(true)}
            className="grid size-11 place-items-center rounded-lg text-muted-foreground hover:bg-white/5 hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand/50"
            aria-label="Open navigation"
            aria-expanded={mobileOpen}
            aria-controls="mobile-navigation"
          >
            <Menu className="size-5" />
          </button>
          <a href="#/dashboard" className="flex min-h-11 items-center gap-2 rounded-lg px-1 text-sm font-semibold tracking-tight">
            <span className="grid size-8 place-items-center rounded-lg bg-gradient-to-br from-brand to-emerald-600 text-brand-foreground">
              <ShieldCheck className="size-4" />
            </span>
            amo<span className="text-brand">·</span>enc
          </a>
          <Button variant="ghost" size="icon" className="ml-auto lg:size-8" onClick={() => void lock()} aria-label="Lock vault" title="Lock vault">
            <Lock className="size-4" />
          </Button>
        </header>

        <main
          ref={mainRef}
          key={route.name + ("root" in route ? route.root : "") + ("path" in route ? route.path : "")}
          className="min-h-0 flex-1 overflow-x-hidden overflow-y-auto pb-[env(safe-area-inset-bottom)]"
        >
          {page}
        </main>
      </div>
    </div>
  );
}

function Splash({ error, onRetry }: { error?: string | null; onRetry?: () => void }) {
  return (
    <div className="flex min-h-dvh flex-col items-center justify-center gap-4 bg-background bg-ambient">
      <div className="grid size-14 place-items-center rounded-2xl bg-gradient-to-br from-brand to-emerald-600 text-brand-foreground shadow-glow">
        <ShieldCheck className="size-7" />
      </div>
      {error ? (
        <div className="max-w-sm text-center">
          <p className="text-sm text-red-200">{error}</p>
          {onRetry && (
            <Button variant="outline" size="sm" className="mt-4" onClick={onRetry}>
              Try again
            </Button>
          )}
        </div>
      ) : (
        <div className="flex items-center gap-2 text-sm text-muted-foreground">
          <Loader2 className="size-4 animate-spin" /> Connecting to amo-enc-web…
        </div>
      )}
    </div>
  );
}

export default function App() {
  const [status, setStatus] = useState<AuthStatus | null>(null);
  const [error, setError] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    try {
      const s = await api.authStatus();
      setStatus(s);
      setError(null);
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Unable to reach the server");
    }
  }, []);

  useEffect(() => {
    void refresh();
    const onUnauthorized = () => void refresh();
    window.addEventListener("amo:unauthorized", onUnauthorized);
    const onFocus = () => {
      if (document.visibilityState === "visible") void refresh();
    };
    document.addEventListener("visibilitychange", onFocus);
    return () => {
      window.removeEventListener("amo:unauthorized", onUnauthorized);
      document.removeEventListener("visibilitychange", onFocus);
    };
  }, [refresh]);

  useEffect(() => {
    if (!status && !error) return;
    if (status?.authenticated && status.locked && !window.location.hash.startsWith("#/")) {
      navigate(filesHash(0, ""));
    }
  }, [status, error]);

  let content: ReactNode;
  if (!status) {
    content = <Splash error={error} onRetry={() => void refresh()} />;
  } else if (!status.authenticated) {
    content = <LoginScreen onSuccess={refresh} />;
  } else if (status.locked) {
    content = (
      <UnlockScreen
        username={status.username}
        onUnlocked={refresh}
        onLogout={async () => {
          await api.logout();
          await refresh();
        }}
      />
    );
  } else {
    content = <Shell status={status} onStatusChange={refresh} />;
  }

  return (
    <>
      {content}
      <Toaster />
    </>
  );
}
