import { useState, type FormEvent } from "react";
import { Eye, EyeOff, KeyRound, Loader2, LockKeyhole, LogIn, ShieldCheck, TriangleAlert } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { api, ApiError } from "@/lib/api";
import { cn } from "@/lib/utils";

function Aurora() {
  return (
    <div className="pointer-events-none fixed inset-0 overflow-hidden">
      <div className="absolute inset-0 bg-grid opacity-60 [mask-image:radial-gradient(ellipse_at_center,black_20%,transparent_75%)]" />
      <div className="absolute -top-40 left-1/2 h-[34rem] w-[46rem] -translate-x-1/2 rounded-full bg-brand/15 blur-[120px]" />
      <div className="absolute -bottom-52 -right-24 h-[28rem] w-[28rem] rounded-full bg-sky-500/10 blur-[110px]" />
    </div>
  );
}

function BrandMark({ size = "md" }: { size?: "md" | "lg" }) {
  return (
    <div
      className={cn(
        "relative grid place-items-center rounded-2xl bg-gradient-to-br from-brand/90 to-emerald-600 text-brand-foreground shadow-glow",
        size === "lg" ? "size-14" : "size-10",
      )}
    >
      <ShieldCheck className={size === "lg" ? "size-8" : "size-5"} strokeWidth={2.2} />
    </div>
  );
}

function ErrorBanner({ message }: { message: string }) {
  return (
    <div className="flex items-start gap-2.5 rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2.5 text-sm text-red-200">
      <TriangleAlert className="mt-0.5 size-4 shrink-0 text-red-300" />
      <span className="min-w-0 break-words">{message}</span>
    </div>
  );
}

function PasswordInput({
  value,
  onChange,
  placeholder,
  autoFocus,
  autoComplete,
  disabled,
}: {
  value: string;
  onChange: (v: string) => void;
  placeholder: string;
  autoFocus?: boolean;
  autoComplete?: string;
  disabled?: boolean;
}) {
  const [visible, setVisible] = useState(false);
  return (
    <div className="relative">
      <Input
        type={visible ? "text" : "password"}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        autoFocus={autoFocus}
        autoComplete={autoComplete}
        disabled={disabled}
        className="h-11 bg-black/30 pr-12 text-[15px]"
      />
      <button
        type="button"
        tabIndex={-1}
        onClick={() => setVisible((v) => !v)}
        className="absolute right-0.5 top-1/2 grid size-11 -translate-y-1/2 place-items-center rounded-lg text-muted-foreground transition-colors hover:bg-white/5 hover:text-foreground"
        aria-label={visible ? "Hide password" : "Show password"}
      >
        {visible ? <EyeOff className="size-4" /> : <Eye className="size-4" />}
      </button>
    </div>
  );
}

export function LoginScreen({ onSuccess }: { onSuccess: () => Promise<void> | void }) {
  const [username, setUsername] = useState("admin");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (busy) return;
    setError(null);
    setBusy(true);
    try {
      await api.login(username.trim(), password);
      await onSuccess();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Sign in failed");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="relative flex min-h-dvh items-center justify-center bg-background bg-ambient px-4 py-10">
      <Aurora />
      <div className="relative w-full max-w-[26rem]">
        <div className="mb-8 flex flex-col items-center text-center">
          <BrandMark size="lg" />
          <h1 className="mt-5 text-2xl font-semibold tracking-tight">
            amo<span className="text-brand">·</span>enc<span className="text-muted-foreground font-normal">-web</span>
          </h1>
          <p className="mt-1.5 text-sm text-muted-foreground">Encrypted file manager · your files stay in place</p>
        </div>

        <form onSubmit={submit} className="glass rounded-2xl p-6 shadow-2xl shadow-black/50 sm:p-7">
          <div className="mb-5">
            <h2 className="text-lg font-medium">Welcome back</h2>
            <p className="mt-0.5 text-sm text-muted-foreground">Sign in to manage your encrypted library.</p>
          </div>
          <div className="space-y-4">
            <label className="block space-y-1.5">
              <span className="text-xs font-medium uppercase tracking-wider text-muted-foreground">Username</span>
              <Input
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="admin"
                autoComplete="username"
                autoCapitalize="none"
                spellCheck={false}
                disabled={busy}
                className="h-11 bg-black/30"
              />
            </label>
            <label className="block space-y-1.5">
              <span className="text-xs font-medium uppercase tracking-wider text-muted-foreground">Password</span>
              <PasswordInput
                value={password}
                onChange={setPassword}
                placeholder="Your web login password"
                autoFocus
                autoComplete="current-password"
                disabled={busy}
              />
            </label>
            {error && <ErrorBanner message={error} />}
            <Button type="submit" variant="brand" className="h-11 w-full text-[15px] font-semibold" disabled={busy || !username.trim() || !password}>
              {busy ? <Loader2 className="size-4 animate-spin" /> : <LogIn className="size-4" />}
              {busy ? "Signing in…" : "Sign in"}
            </Button>
          </div>
        </form>

        <p className="mt-6 text-center text-xs leading-relaxed text-muted-foreground">
          Sessions expire automatically. Passwords are hashed with Argon2id and never stored in plaintext.
        </p>
      </div>
    </div>
  );
}

export function UnlockScreen({
  username,
  onUnlocked,
  onLogout,
}: {
  username: string;
  onUnlocked: () => Promise<void> | void;
  onLogout: () => Promise<void> | void;
}) {
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (busy || !password) return;
    setError(null);
    setBusy(true);
    try {
      await api.unlock(password);
      setPassword("");
      await onUnlocked();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Unlock failed");
      setPassword("");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="relative flex min-h-dvh items-center justify-center bg-background bg-ambient px-4 py-10">
      <Aurora />
      <div className="relative w-full max-w-[26rem]">
        <div className="mb-8 flex flex-col items-center text-center">
          <div className="relative grid size-14 place-items-center rounded-2xl border border-white/10 bg-white/5">
            <LockKeyhole className="size-7 text-brand" />
          </div>
          <h1 className="mt-5 text-2xl font-semibold tracking-tight">Vault is locked</h1>
          <p className="mt-1.5 max-w-xs text-sm leading-relaxed text-muted-foreground">
            Enter your master password to derive the encryption key in memory. It is never written to disk.
          </p>
        </div>

        <form onSubmit={submit} className="glass rounded-2xl p-6 shadow-2xl shadow-black/50 sm:p-7">
          <div className="mb-5 flex items-center justify-between gap-3 rounded-lg border border-white/5 bg-black/20 px-3 py-2 text-sm">
            <span className="text-muted-foreground">Signed in as</span>
            <span className="font-medium">{username}</span>
          </div>
          <div className="space-y-4">
            <label className="block space-y-1.5">
              <span className="flex items-center gap-1.5 text-xs font-medium uppercase tracking-wider text-muted-foreground">
                <KeyRound className="size-3.5" /> Master password
              </span>
              <PasswordInput
                value={password}
                onChange={setPassword}
                placeholder="Master password"
                autoFocus
                autoComplete="off"
                disabled={busy}
              />
            </label>
            {error && <ErrorBanner message={error} />}
            <Button type="submit" variant="brand" className="h-11 w-full text-[15px] font-semibold" disabled={busy || !password}>
              {busy ? <Loader2 className="size-4 animate-spin" /> : <LockKeyhole className="size-4" />}
              {busy ? "Deriving key…" : "Unlock vault"}
            </Button>
            <button
              type="button"
              onClick={() => void onLogout()}
              disabled={busy}
              className="min-h-11 w-full rounded-md py-2.5 text-center text-sm text-muted-foreground transition-colors hover:text-foreground disabled:opacity-50"
            >
              Sign out instead
            </button>
          </div>
        </form>

        <p className="mt-6 text-center text-xs leading-relaxed text-muted-foreground">
          Decryption happens in RAM only. The key lives in the server process until you lock the vault or sign out.
        </p>
      </div>
    </div>
  );
}
