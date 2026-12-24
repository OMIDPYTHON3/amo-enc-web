import { useEffect, useState } from "react";
import {
  CheckCircle2,
  Clock,
  Cookie,
  Cpu,
  FolderOpen,
  KeyRound,
  Loader2,
  Lock,
  Server,
  ShieldCheck,
  UserRound,
} from "lucide-react";
import { api, ApiError, type AuthStatus, type RootInfo, type SettingsResponse } from "@/lib/api";
import { filesHash } from "@/lib/router";
import { cn } from "@/lib/utils";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Separator } from "@/components/ui/separator";

function Row({ icon, label, value }: { icon: React.ReactNode; label: string; value: React.ReactNode }) {
  return (
    <div className="flex items-start gap-3 py-3 first:pt-0 last:pb-0">
      <div className="mt-0.5 text-muted-foreground">{icon}</div>
      <div className="min-w-0 flex-1">
        <div className="text-xs uppercase tracking-wider text-muted-foreground">{label}</div>
        <div className="mt-0.5 break-words text-sm">{value}</div>
      </div>
    </div>
  );
}

export function SecurityPage({
  status,
  onLock,
  locking,
}: {
  status: AuthStatus;
  onLock: () => void;
  locking: boolean;
}) {
  const [roots, setRoots] = useState<RootInfo[] | null>(null);
  const [unlocked, setUnlocked] = useState<boolean | null>(null);
  const [settings, setSettings] = useState<SettingsResponse | null>(null);
  const [savingAlgorithm, setSavingAlgorithm] = useState<string | null>(null);
  const [savedAlgorithm, setSavedAlgorithm] = useState<string | null>(null);
  const [settingsError, setSettingsError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    api
      .stats()
      .then((s) => {
        if (cancelled) return;
        setRoots(s.roots);
        setUnlocked(s.unlocked);
      })
      .catch(() => {
        if (!cancelled) setRoots([]);
      });
    api
      .settings()
      .then((s) => {
        if (!cancelled) setSettings(s);
      })
      .catch((e) => {
        if (!cancelled) {
          setSettingsError(e instanceof ApiError ? e.message : "Could not load encryption settings");
        }
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const currentAlgorithm = settings?.algorithms.find((a) => a.id === settings.algorithm);

  async function chooseAlgorithm(id: string) {
    if (!settings || settings.algorithm === id || savingAlgorithm) return;
    setSavingAlgorithm(id);
    setSettingsError(null);
    setSavedAlgorithm(null);
    try {
      const next = await api.updateSettings(id);
      setSettings(next);
      setSavedAlgorithm(next.algorithm);
    } catch (e) {
      setSettingsError(e instanceof ApiError ? e.message : "Could not save the encryption algorithm");
    } finally {
      setSavingAlgorithm(null);
    }
  }

  return (
    <div className="mx-auto w-full max-w-5xl px-4 py-6 sm:px-6 lg:px-8 lg:py-8">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight sm:text-[28px]">Security</h1>
          <p className="mt-1 text-sm text-muted-foreground">Session state, vault key and the protections active on this server.</p>
        </div>
        <Button variant="outline" size="sm" className="border-white/10 bg-white/[0.03]" onClick={onLock} disabled={locking}>
          {locking ? <Loader2 className="size-3.5 animate-spin" /> : <Lock className="size-3.5" />}
          Lock vault now
        </Button>
      </div>

      <div className="mt-6 grid gap-6 lg:grid-cols-2">
        <Card className="glass border-0">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <UserRound className="size-4 text-sky-300" /> Account &amp; session
            </CardTitle>
            <CardDescription>How you are authenticated to this instance.</CardDescription>
          </CardHeader>
          <CardContent className="divide-y divide-white/5">
            <Row icon={<UserRound className="size-4" />} label="Signed in as" value={<span className="font-medium">{status.username}</span>} />
            <Row
              icon={<ShieldCheck className="size-4 text-brand" />}
              label="Vault key"
              value={
                unlocked === false ? (
                  <span className="text-amber-300">Locked</span>
                ) : (
                  <span className="flex items-center gap-1.5 text-brand">
                    <CheckCircle2 className="size-3.5" /> Unlocked · master key held in RAM only
                  </span>
                )
              }
            />
            <Row icon={<Cookie className="size-4" />} label="Session cookie" value={<span className="font-mono text-xs">amo_session · HttpOnly · SameSite=Strict</span>} />
            <Row icon={<Clock className="size-4" />} label="Session storage" value="In memory only — restarting the server or signing out revokes every session." />
            <Row icon={<ShieldCheck className="size-4" />} label="CSRF protection" value="SameSite=Strict cookie + required X-Requested-With header + same-origin check on writes." />
          </CardContent>
        </Card>

        <Card className="glass border-0">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <KeyRound className="size-4 text-brand" /> Cryptography
            </CardTitle>
            <CardDescription>Algorithms used for files and credentials.</CardDescription>
          </CardHeader>
          <CardContent className="divide-y divide-white/5">
            <Row
              icon={<Lock className="size-4" />}
              label="File encryption"
              value={
                <span className="font-mono text-xs">
                  {currentAlgorithm
                    ? `${currentAlgorithm.name} · ${currentAlgorithm.nonce_len}-byte random nonce per chunk · per-chunk AAD`
                    : "XChaCha20-Poly1305 or AES-256-GCM · auto-detected from each file header"}
                </span>
              }
            />
            <Row icon={<KeyRound className="size-4" />} label="Key derivation" value={<span className="font-mono text-xs">Argon2id (master key) → HKDF-SHA256 (per-file key)</span>} />
            <Row icon={<ShieldCheck className="size-4" />} label="Credential hashing" value="Argon2id PHC hashes for the web login and the master-password verifier. No plaintext passwords or keys are stored." />
            <Row icon={<Cpu className="size-4" />} label="Decryption model" value="Chunks are authenticated and decrypted on demand in RAM. No plaintext copies are written for viewing or streaming." />
            <Row icon={<Server className="size-4" />} label="Transport" value="HTTP is fine on localhost. For LAN exposure put the server behind an HTTPS reverse proxy (or an SSH tunnel)." />
            <div className="pt-4">
              <div className="text-xs uppercase tracking-wider text-muted-foreground">Default for new files</div>
              <p className="mt-1 text-xs leading-relaxed text-muted-foreground">
                Used for new .amo containers encrypted from this web UI. Existing files keep the cipher recorded in their header and decrypt automatically.
              </p>
              {settings ? (
                <div className="mt-3 grid gap-2 sm:grid-cols-2" role="radiogroup" aria-label="Default encryption algorithm">
                  {settings.algorithms.map((algo) => {
                    const active = settings.algorithm === algo.id;
                    const saving = savingAlgorithm === algo.id;
                    return (
                      <button
                        key={algo.id}
                        type="button"
                        role="radio"
                        aria-checked={active}
                        disabled={savingAlgorithm !== null}
                        onClick={() => void chooseAlgorithm(algo.id)}
                        className={cn(
                          "min-h-11 min-w-0 rounded-lg border px-3 py-2.5 text-left transition-colors disabled:cursor-wait disabled:opacity-60",
                          active
                            ? "border-brand/50 bg-brand/10 text-foreground"
                            : "border-white/10 bg-white/[0.03] text-muted-foreground hover:bg-white/[0.06]",
                        )}
                      >
                        <span className="flex items-center gap-2 text-sm font-medium">
                          {saving ? (
                            <Loader2 className="size-4 shrink-0 animate-spin" />
                          ) : active ? (
                            <CheckCircle2 className="size-4 shrink-0 text-brand" />
                          ) : (
                            <Lock className="size-3.5 shrink-0" />
                          )}
                          {algo.name}
                        </span>
                        <span className="mt-1 block break-words text-[11px] leading-relaxed text-muted-foreground">{algo.description}</span>
                      </button>
                    );
                  })}
                </div>
              ) : !settingsError ? (
                <div className="mt-3 flex items-center gap-2 text-xs text-muted-foreground">
                  <Loader2 className="size-4 animate-spin" /> Loading encryption settings…
                </div>
              ) : null}
              {settingsError && (
                <p role="alert" className="mt-3 text-xs text-red-300">
                  {settingsError}
                </p>
              )}
              {savedAlgorithm && (
                <p role="status" className="mt-3 text-xs text-brand">
                  Saved to config.toml — new encryptions will use this algorithm.
                </p>
              )}
            </div>
          </CardContent>
        </Card>
      </div>

      <Card className="glass mt-6 border-0">
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <FolderOpen className="size-4 text-violet-300" /> Allowed roots
          </CardTitle>
          <CardDescription>The app can never read or write outside these directories. Symlinks are never followed.</CardDescription>
        </CardHeader>
        <CardContent>
          {!roots ? (
            <div className="flex items-center gap-2 text-sm text-muted-foreground">
              <Loader2 className="size-4 animate-spin" /> Loading roots…
            </div>
          ) : roots.length === 0 ? (
            <p className="text-sm text-muted-foreground">No roots configured.</p>
          ) : (
            <div className="divide-y divide-white/5">
              {roots.map((r) => (
                <div key={r.index} className="flex flex-wrap items-center gap-3 py-3 first:pt-0 last:pb-0">
                  <div className="grid size-9 shrink-0 place-items-center rounded-lg bg-white/5 text-brand">
                    <FolderOpen className="size-4" />
                  </div>
                  <div className="min-w-0 flex-1">
                    <div className="text-sm font-medium">{r.name}</div>
                    <div className="break-all font-mono text-[11px] text-muted-foreground">{r.path}</div>
                  </div>
                  <Button variant="ghost" size="sm" asChild>
                    <a href={filesHash(r.index, "")}>Browse</a>
                  </Button>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      <Separator className="my-6 bg-white/5" />
      <p className="text-xs leading-relaxed text-muted-foreground">
        Server settings (bind address, port, KDF cost, session lifetime, upload limits and allowed roots) live in{" "}
        <code className="rounded bg-white/5 px-1 py-0.5 font-mono">config.toml</code>. Run{" "}
        <code className="rounded bg-white/5 px-1 py-0.5 font-mono">amo-enc-web --config</code> to print its location or{" "}
        <code className="rounded bg-white/5 px-1 py-0.5 font-mono">amo-enc-web --setup</code> to run the setup wizard again.
      </p>
    </div>
  );
}
