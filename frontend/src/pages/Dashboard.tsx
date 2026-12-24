import { useCallback, useEffect, useState } from "react";
import {
  Activity as ActivityIcon,
  ArrowRight,
  CheckCircle2,
  Database,
  File as FileIcon,
  FileText,
  FolderOpen,
  HardDrive,
  KeyRound,
  Loader2,
  Lock,
  LockOpen,
  RefreshCw,
  ShieldCheck,
  TriangleAlert,
  Upload,
} from "lucide-react";
import { api, ApiError, type Activity, type RootInfo, type SettingsResponse, type StatsResponse } from "@/lib/api";
import { filesHash } from "@/lib/router";
import { formatBytes, timeAgo, formatDate } from "@/lib/utils";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Progress } from "@/components/ui/progress";
import { Skeleton } from "@/components/ui/skeleton";
import { cn } from "@/lib/utils";

function activityIcon(kind: string) {
  switch (kind) {
    case "encrypt":
      return <Lock className="size-4" />;
    case "decrypt":
      return <LockOpen className="size-4" />;
    case "upload":
      return <Upload className="size-4" />;
    case "delete":
      return <TriangleAlert className="size-4" />;
    case "unlock":
      return <KeyRound className="size-4" />;
    case "recovery":
      return <ShieldCheck className="size-4" />;
    case "mkdir":
    case "rename":
      return <FolderOpen className="size-4" />;
    default:
      return <ActivityIcon className="size-4" />;
  }
}

function activityTone(kind: string): string {
  switch (kind) {
    case "encrypt":
      return "bg-brand/12 text-brand";
    case "decrypt":
      return "bg-sky-500/12 text-sky-300";
    case "upload":
      return "bg-violet-500/12 text-violet-300";
    case "delete":
      return "bg-red-500/12 text-red-300";
    case "unlock":
    case "recovery":
      return "bg-amber-500/12 text-amber-300";
    default:
      return "bg-white/6 text-muted-foreground";
  }
}

function StatCard({
  label,
  value,
  hint,
  icon,
  accent,
  loading,
}: {
  label: string;
  value: string;
  hint: React.ReactNode;
  icon: React.ReactNode;
  accent: string;
  loading?: boolean;
}) {
  return (
    <div className="glass relative overflow-hidden rounded-2xl p-5">
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="text-xs font-medium uppercase tracking-wider text-muted-foreground">{label}</div>
          {loading ? (
            <Skeleton className="mt-3 h-8 w-24" />
          ) : (
            <div className="mt-2 truncate text-[28px] font-semibold leading-none tracking-tight tabular-nums">{value}</div>
          )}
          <div className="mt-2 text-xs text-muted-foreground">{loading ? <Skeleton className="h-3.5 w-28" /> : hint}</div>
        </div>
        <div className={cn("grid size-10 shrink-0 place-items-center rounded-xl", accent)}>{icon}</div>
      </div>
    </div>
  );
}

export function Dashboard() {
  const [data, setData] = useState<StatsResponse | null>(null);
  const [activity, setActivity] = useState<Activity[] | null>(null);
  const [settings, setSettings] = useState<SettingsResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [refreshing, setRefreshing] = useState(false);

  const load = useCallback(async () => {
    setRefreshing(true);
    try {
      const [stats, act, cfg] = await Promise.all([
        api.stats(),
        api.activity(12),
        api.settings().catch(() => null),
      ]);
      setData(stats);
      setActivity(act);
      setSettings(cfg);
      setError(null);
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Failed to load dashboard");
    } finally {
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const stats = data?.stats;
  const loading = !stats && !error;
  const total = stats?.total ?? 0;
  const encrypted = stats?.encrypted ?? 0;
  const ratio = total > 0 ? Math.round((encrypted / total) * 100) : 0;
  const roots: RootInfo[] = data?.roots ?? [];

  return (
    <div className="mx-auto w-full max-w-6xl px-4 py-6 sm:px-6 lg:px-8 lg:py-8">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight sm:text-[28px]">Dashboard</h1>
          <p className="mt-1 text-sm text-muted-foreground">Overview of your encrypted library and recent activity.</p>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="outline" size="sm" className="border-white/10 bg-white/[0.03]" onClick={() => void load()} disabled={refreshing}>
            {refreshing ? <Loader2 className="size-3.5 animate-spin" /> : <RefreshCw className="size-3.5" />}
            Refresh
          </Button>
          <Button variant="brand" size="sm" asChild>
            <a href={filesHash(roots[0]?.index ?? 0, "")}>
              <FolderOpen className="size-3.5" /> Open files
            </a>
          </Button>
        </div>
      </div>

      {error && (
        <div className="mt-6 flex items-center gap-3 rounded-xl border border-destructive/30 bg-destructive/10 px-4 py-3 text-sm text-red-200">
          <TriangleAlert className="size-4 shrink-0" />
          <span className="flex-1">{error}</span>
          <Button variant="outline" size="sm" onClick={() => void load()}>
            Retry
          </Button>
        </div>
      )}

      <div className="mt-6 grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard
          label="Total files"
          value={total.toLocaleString()}
          hint={`${(stats?.plain ?? 0).toLocaleString()} plain · ${(stats?.incomplete ?? 0).toLocaleString()} incomplete`}
          icon={<FileIcon className="size-5" />}
          accent="bg-sky-500/12 text-sky-300"
          loading={loading}
        />
        <StatCard
          label="Encrypted files"
          value={encrypted.toLocaleString()}
          hint={`${ratio}% of all files are sealed in .amo containers`}
          icon={<ShieldCheck className="size-5" />}
          accent="bg-brand/12 text-brand"
          loading={loading}
        />
        <StatCard
          label="Storage used"
          value={formatBytes(stats?.total_bytes ?? 0)}
          hint="Across all allowed roots"
          icon={<HardDrive className="size-5" />}
          accent="bg-violet-500/12 text-violet-300"
          loading={loading}
        />
        <StatCard
          label="Encrypted data"
          value={formatBytes(stats?.encrypted_bytes ?? 0)}
          hint="On-disk size of encrypted containers"
          icon={<Lock className="size-5" />}
          accent="bg-amber-500/12 text-amber-300"
          loading={loading}
        />
      </div>

      <div className="mt-6 grid grid-cols-1 gap-6 lg:grid-cols-5">
        <Card className="glass border-0 lg:col-span-2">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldCheck className="size-4 text-brand" /> Encryption status
            </CardTitle>
            <CardDescription>How much of your library is protected at rest.</CardDescription>
          </CardHeader>
          <CardContent>
            {loading ? (
              <div className="space-y-4">
                <Skeleton className="h-10 w-28" />
                <Skeleton className="h-2.5 w-full" />
                <Skeleton className="h-16 w-full" />
              </div>
            ) : (
              <>
                <div className="flex items-end justify-between gap-3">
                  <div className="text-4xl font-semibold tracking-tight tabular-nums">
                    {ratio}
                    <span className="text-xl text-muted-foreground">%</span>
                  </div>
                  <div className="text-right text-xs leading-relaxed text-muted-foreground">
                    <div>
                      <span className="font-medium text-foreground">{encrypted}</span> encrypted
                    </div>
                    <div>
                      <span className="font-medium text-foreground">{stats?.plain ?? 0}</span> plain
                    </div>
                  </div>
                </div>
                <Progress value={ratio} className="mt-4 h-2.5 bg-white/6 [&>[data-slot=progress-indicator]]:bg-gradient-to-r [&>[data-slot=progress-indicator]]:from-brand [&>[data-slot=progress-indicator]]:to-emerald-400" />
                <div className="mt-5 space-y-2.5 rounded-xl border border-white/5 bg-black/20 p-3.5 text-sm">
                  <div className="flex items-center justify-between gap-2">
                    <span className="flex items-center gap-2 text-muted-foreground">
                      <CheckCircle2 className="size-4 text-brand" /> Vault key
                    </span>
                    <span className="font-medium text-brand">{data?.unlocked ? "In memory" : "Locked"}</span>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="flex items-center gap-2 text-muted-foreground">
                      <Database className="size-4 text-sky-300" /> Cipher
                    </span>
                    <span className="font-mono text-xs">
                      {settings?.algorithms.find((a) => a.id === settings.algorithm)?.name ?? "XChaCha20-Poly1305 / AES-256-GCM"}
                    </span>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="flex items-center gap-2 text-muted-foreground">
                      <KeyRound className="size-4 text-amber-300" /> KDF
                    </span>
                    <span className="font-mono text-xs">Argon2id + HKDF-SHA256</span>
                  </div>
                </div>
                {(stats?.incomplete ?? 0) > 0 && (
                  <a href="#/recovery" className="mt-4 flex items-center gap-2.5 rounded-lg border border-amber-400/25 bg-amber-400/10 px-3 py-2.5 text-xs text-amber-200 transition-colors hover:bg-amber-400/15">
                    <TriangleAlert className="size-4 shrink-0" />
                    <span className="flex-1">
                      {stats?.incomplete} leftover temporary file{stats?.incomplete === 1 ? "" : "s"} found. Review in Recovery.
                    </span>
                    <ArrowRight className="size-3.5" />
                  </a>
                )}
              </>
            )}
          </CardContent>
        </Card>

        <Card className="glass border-0 lg:col-span-3">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <FileText className="size-4 text-sky-300" /> Allowed roots
            </CardTitle>
            <CardDescription>Files are encrypted in place inside these directories.</CardDescription>
          </CardHeader>
          <CardContent>
            {loading ? (
              <div className="space-y-3">
                <Skeleton className="h-16 w-full" />
                <Skeleton className="h-16 w-full" />
              </div>
            ) : roots.length === 0 ? (
              <div className="rounded-xl border border-dashed border-white/10 px-4 py-8 text-center text-sm text-muted-foreground">
                No roots configured. Run <code className="rounded bg-white/5 px-1.5 py-0.5 font-mono text-xs">amo-enc-web --setup</code> to add directories.
              </div>
            ) : (
              <div className="space-y-2.5">
                {roots.map((r) => (
                  <a
                    key={r.index}
                    href={filesHash(r.index, "")}
                    className="group flex items-center gap-3 rounded-xl border border-white/5 bg-black/20 px-3.5 py-3 transition-colors hover:border-brand/25 hover:bg-brand/[0.06]"
                  >
                    <div className="grid size-9 shrink-0 place-items-center rounded-lg bg-white/5 text-brand">
                      <FolderOpen className="size-4.5" />
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="truncate text-sm font-medium">{r.name}</div>
                      <div className="truncate font-mono text-[11px] text-muted-foreground">{r.path}</div>
                    </div>
                    <span className="rounded-md bg-white/5 px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground">root {r.index}</span>
                    <ArrowRight className="size-4 text-muted-foreground transition-transform group-hover:translate-x-0.5 group-hover:text-brand" />
                  </a>
                ))}
              </div>
            )}
          </CardContent>
        </Card>
      </div>

      <Card className="glass mt-6 border-0">
        <CardHeader className="flex flex-row items-center justify-between gap-4 space-y-0">
          <div>
            <CardTitle className="flex items-center gap-2 text-base">
              <ActivityIcon className="size-4 text-violet-300" /> Recent activity
            </CardTitle>
            <CardDescription>Encryption, decryption, uploads and file operations.</CardDescription>
          </div>
        </CardHeader>
        <CardContent>
          {!activity ? (
            <div className="space-y-3">
              {[0, 1, 2].map((i) => (
                <Skeleton key={i} className="h-12 w-full" />
              ))}
            </div>
          ) : activity.length === 0 ? (
            <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-white/10 px-4 py-10 text-center">
              <div className="grid size-11 place-items-center rounded-xl bg-white/5 text-muted-foreground">
                <ActivityIcon className="size-5" />
              </div>
              <p className="mt-3 text-sm font-medium">No activity yet</p>
              <p className="mt-1 max-w-xs text-xs text-muted-foreground">Upload a file or encrypt something in the file manager and it will show up here.</p>
            </div>
          ) : (
            <ol className="divide-y divide-white/5">
              {activity.map((a) => (
                <li key={a.id} className="flex items-center gap-3 py-3 first:pt-0 last:pb-0">
                  <div className={cn("grid size-9 shrink-0 place-items-center rounded-lg", activityTone(a.kind))}>{activityIcon(a.kind)}</div>
                  <div className="min-w-0 flex-1">
                    <div className="truncate text-sm">{a.message}</div>
                    {a.path && <div className="truncate font-mono text-[11px] text-muted-foreground">{a.path}</div>}
                  </div>
                  <time className="shrink-0 text-xs text-muted-foreground" title={formatDate(a.ts)}>
                    {timeAgo(a.ts)}
                  </time>
                </li>
              ))}
            </ol>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
