import { useCallback, useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  FileWarning,
  HardDrive,
  Loader2,
  RefreshCw,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import { toast } from "sonner";
import { api, ApiError, type Leftover } from "@/lib/api";
import { formatBytes, formatDate, timeAgo } from "@/lib/utils";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";

function kindLabel(kind: string): string {
  if (kind === "encrypt") return "Interrupted encryption";
  if (kind === "decrypt") return "Interrupted decryption";
  return "Incomplete operation";
}

function kindDetail(l: Leftover): string {
  if (l.kind === "encrypt") {
    return `Encryption of “${l.target}” stopped before completion. The original file was never removed.`;
  }
  if (l.kind === "decrypt") {
    return `Decryption of “${l.target}” stopped before completion. The encrypted .amo file is still intact.`;
  }
  return "Temporary file left behind by an interrupted operation.";
}

export function RecoveryPage() {
  const [items, setItems] = useState<Leftover[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [confirmAll, setConfirmAll] = useState(false);

  const load = useCallback(async () => {
    setRefreshing(true);
    try {
      setItems(await api.recovery());
      setError(null);
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Failed to scan for leftovers");
    } finally {
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const byRoot = useMemo(() => {
    const m = new Map<number, Leftover[]>();
    for (const l of items ?? []) {
      const list = m.get(l.root) ?? [];
      list.push(l);
      m.set(l.root, list);
    }
    return m;
  }, [items]);

  const totalBytes = useMemo(() => (items ?? []).reduce((s, l) => s + l.size, 0), [items]);

  async function removeOne(l: Leftover) {
    const key = `${l.root}:${l.path}`;
    setBusyKey(key);
    try {
      const res = await api.cleanup(l.root, [l.path]);
      setItems((prev) => (prev ?? []).filter((x) => !(x.root === l.root && x.path === l.path)));
      toast.success(`Removed ${l.name}`, { description: `${res.removed} temporary file(s) cleaned up` });
    } catch (e) {
      toast.error("Could not remove leftover", { description: e instanceof ApiError ? e.message : "Unknown error" });
    } finally {
      setBusyKey(null);
    }
  }

  async function removeAll() {
    setConfirmAll(false);
    setBusyKey("all");
    let removed = 0;
    let failed = 0;
    for (const [root, list] of byRoot) {
      try {
        const res = await api.cleanup(root, list.map((l) => l.path));
        removed += res.removed;
      } catch (e) {
        failed += 1;
        toast.error(`Root ${root} cleanup failed`, { description: e instanceof ApiError ? e.message : "Unknown error" });
      }
    }
    setBusyKey(null);
    if (failed === 0) {
      toast.success(`Removed ${removed} leftover file${removed === 1 ? "" : "s"}`);
    }
    await load();
  }

  return (
    <div className="mx-auto w-full max-w-5xl px-4 py-6 sm:px-6 lg:px-8 lg:py-8">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight sm:text-[28px]">Recovery</h1>
          <p className="mt-1 text-sm text-muted-foreground">Detect and clean up temporary files left by interrupted encryption or decryption.</p>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="outline" size="sm" className="border-white/10 bg-white/[0.03]" onClick={() => void load()} disabled={refreshing || busyKey === "all"}>
            {refreshing ? <Loader2 className="size-3.5 animate-spin" /> : <RefreshCw className="size-3.5" />}
            Scan again
          </Button>
          <Button variant="destructive" size="sm" onClick={() => setConfirmAll(true)} disabled={!items?.length || busyKey === "all"}>
            {busyKey === "all" ? <Loader2 className="size-3.5 animate-spin" /> : <Trash2 className="size-3.5" />}
            Remove all
          </Button>
        </div>
      </div>

      <div className="glass mt-6 rounded-2xl p-5">
        <div className="flex items-start gap-3">
          <div className="grid size-10 shrink-0 place-items-center rounded-xl bg-brand/12 text-brand">
            <ShieldCheck className="size-5" />
          </div>
          <div className="min-w-0">
            <h2 className="text-sm font-medium">How crash recovery works</h2>
            <p className="mt-1 text-sm leading-relaxed text-muted-foreground">
              Encryption writes a sibling <code className="rounded bg-white/5 px-1 py-0.5 font-mono text-xs text-foreground">.amo-tmp</code> file,
              flushes it, verifies every chunk, and only then renames it and deletes the original. Decryption writes a{" "}
              <code className="rounded bg-white/5 px-1 py-0.5 font-mono text-xs text-foreground">.dec-tmp</code> file and removes the container only
              after the plaintext is verified. If the process is interrupted at any point, the source file is still intact and only the temporary
              leftover remains — removing it is safe.
            </p>
          </div>
        </div>
      </div>

      {error && (
        <div className="mt-6 flex items-center gap-3 rounded-xl border border-destructive/30 bg-destructive/10 px-4 py-3 text-sm text-red-200">
          <AlertTriangle className="size-4 shrink-0" />
          <span className="flex-1">{error}</span>
          <Button variant="outline" size="sm" onClick={() => void load()}>
            Retry
          </Button>
        </div>
      )}

      {!items && !error && (
        <div className="mt-6 space-y-3">
          <Skeleton className="h-24 w-full rounded-2xl" />
          <Skeleton className="h-24 w-full rounded-2xl" />
        </div>
      )}

      {items && items.length === 0 && (
        <Card className="glass mt-6 border-0">
          <CardContent className="flex flex-col items-center justify-center px-6 py-14 text-center">
            <div className="grid size-14 place-items-center rounded-2xl bg-brand/12 text-brand">
              <CheckCircle2 className="size-7" />
            </div>
            <h2 className="mt-4 text-base font-medium">Everything is clean</h2>
            <p className="mt-1.5 max-w-sm text-sm leading-relaxed text-muted-foreground">
              No incomplete temporary files were found in any allowed root. Interrupted operations will appear here for review.
            </p>
          </CardContent>
        </Card>
      )}

      {items && items.length > 0 && (
        <>
          <div className="mt-6 flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
            <Badge variant="secondary" className="rounded-md bg-amber-400/10 text-amber-200">
              <FileWarning className="size-3" /> {items.length} leftover{items.length === 1 ? "" : "s"}
            </Badge>
            <span className="flex items-center gap-1">
              <HardDrive className="size-3.5" /> {formatBytes(totalBytes)} reclaimable
            </span>
          </div>
          <div className="mt-3 space-y-3">
            {items.map((l) => {
              const key = `${l.root}:${l.path}`;
              const busy = busyKey === key || busyKey === "all";
              return (
                <div key={key} className="glass rounded-2xl p-4">
                  <div className="flex flex-wrap items-start gap-4">
                    <div className="grid size-10 shrink-0 place-items-center rounded-xl bg-amber-400/12 text-amber-300">
                      <FileWarning className="size-5" />
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                      <div className="min-w-0 max-w-full break-all font-mono text-sm" title={l.name}>{l.name}</div>
                        <Badge variant="outline" className="border-amber-400/25 bg-amber-400/10 text-[10px] text-amber-200">
                          {kindLabel(l.kind)}
                        </Badge>
                        <Badge variant="outline" className="border-white/10 text-[10px] text-muted-foreground">
                          root {l.root}
                        </Badge>
                      </div>
                      <div className="mt-1 break-all font-mono text-[11px] text-muted-foreground">{l.path}</div>
                      <p className="mt-2 text-sm leading-relaxed text-muted-foreground">{kindDetail(l)}</p>
                      <div className="mt-2 flex flex-wrap items-center gap-4 text-[11px] text-muted-foreground">
                        <span className="flex items-center gap-1">
                          <HardDrive className="size-3" /> {formatBytes(l.size)}
                        </span>
                        <span className="flex items-center gap-1" title={formatDate(l.modified)}>
                          <Clock className="size-3" /> {timeAgo(l.modified)}
                        </span>
                      </div>
                    </div>
                    <Button
                      variant="outline"
                      size="sm"
                      className="border-red-400/20 bg-red-400/5 text-red-200 hover:bg-red-400/15 hover:text-red-100"
                      onClick={() => void removeOne(l)}
                      disabled={busy}
                    >
                      {busyKey === key ? <Loader2 className="size-3.5 animate-spin" /> : <Trash2 className="size-3.5" />}
                      Remove
                    </Button>
                  </div>
                </div>
              );
            })}
          </div>
        </>
      )}

      <Dialog open={confirmAll} onOpenChange={setConfirmAll}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>Remove all leftover files?</DialogTitle>
            <DialogDescription>
              This permanently deletes {items?.length ?? 0} temporary file{items?.length === 1 ? "" : "s"} ({formatBytes(totalBytes)}). Original and
              encrypted files are not touched.
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button variant="outline" onClick={() => setConfirmAll(false)}>
              Cancel
            </Button>
            <Button variant="destructive" onClick={() => void removeAll()}>
              <Trash2 className="size-4" /> Remove all
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
