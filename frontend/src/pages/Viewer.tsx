import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  ChevronLeft,
  ChevronRight,
  CircleAlert,
  Download,
  ExternalLink,
  File as FileIcon,
  Loader2,
  Lock,
  RotateCcw,
  RotateCw,
  ZoomIn,
  ZoomOut,
} from "lucide-react";
import { api, ApiError, downloadUrl, mediaUrl, type Entry } from "@/lib/api";
import { filesHash, navigate, viewHash } from "@/lib/router";
import { categoryOf, effectiveName, isSubtitle, type FileCategory } from "@/lib/filekind";
import { cn, formatBytes, formatDate } from "@/lib/utils";
import { AudioPlayer, VideoPlayer, type SubtitleRef } from "@/components/MediaPlayers";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";

function parentOf(rel: string): string {
  const i = rel.lastIndexOf("/");
  return i === -1 ? "" : rel.slice(0, i);
}

function baseName(rel: string): string {
  const i = rel.lastIndexOf("/");
  return i === -1 ? rel : rel.slice(i + 1);
}

function ImageStage({
  root,
  entry,
  gallery,
  index,
}: {
  root: number;
  entry: Entry;
  gallery: Entry[];
  index: number;
}) {
  const [scale, setScale] = useState(1);
  const [rotate, setRotate] = useState(0);
  const [offset, setOffset] = useState({ x: 0, y: 0 });
  const [failed, setFailed] = useState(false);
  const [drag, setDrag] = useState(false);
  const dragRef = useRef<{ x: number; y: number; ox: number; oy: number } | null>(null);
  const stageRef = useRef<HTMLDivElement | null>(null);
  const scaleRef = useRef(1);

  const reset = useCallback(() => {
    scaleRef.current = 1;
    setScale(1);
    setRotate(0);
    setOffset({ x: 0, y: 0 });
  }, []);

  useEffect(() => {
    reset();
    setFailed(false);
  }, [entry.rel, reset]);

  const zoomTo = useCallback((next: number) => {
    const s = Math.min(8, Math.max(0.25, Math.round(next * 100) / 100));
    scaleRef.current = s;
    setScale(s);
    if (s <= 1) setOffset({ x: 0, y: 0 });
  }, []);

  const zoomBy = useCallback(
    (factor: number) => {
      zoomTo(scaleRef.current * factor);
    },
    [zoomTo],
  );

  useEffect(() => {
    const el = stageRef.current;
    if (!el) return;
    const onWheel = (ev: WheelEvent) => {
      ev.preventDefault();
      zoomBy(ev.deltaY < 0 ? 1.12 : 0.89);
    };
    el.addEventListener("wheel", onWheel, { passive: false });
    return () => el.removeEventListener("wheel", onWheel);
  }, [zoomBy, entry.rel]);

  const canGallery = gallery.length > 1;
  const go = useCallback(
    (delta: number) => {
      if (!canGallery) return;
      const next = (index + delta + gallery.length) % gallery.length;
      navigate(viewHash(root, gallery[next].rel));
    },
    [canGallery, gallery, index, root],
  );

  useEffect(() => {
    function onKey(ev: KeyboardEvent) {
      const t = ev.target as HTMLElement | null;
      if (t && (t.tagName === "INPUT" || t.tagName === "TEXTAREA" || t.isContentEditable)) return;
      if (ev.key === "ArrowLeft") {
        ev.preventDefault();
        go(-1);
      } else if (ev.key === "ArrowRight") {
        ev.preventDefault();
        go(1);
      } else if (ev.key === "+" || ev.key === "=") {
        ev.preventDefault();
        zoomBy(1.25);
      } else if (ev.key === "-") {
        ev.preventDefault();
        zoomBy(0.8);
      } else if (ev.key === "0") {
        ev.preventDefault();
        reset();
      }
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [go, zoomBy, reset]);

  return (
    <div className="relative overflow-hidden rounded-2xl border border-white/10 bg-black/50">
      <div
        ref={stageRef}
        className={cn(
          "relative flex h-[min(68vh,720px)] min-h-[260px] w-full touch-none items-center justify-center overflow-hidden bg-[radial-gradient(circle_at_center,oklch(0.22_0.01_165),oklch(0.1_0_0))] sm:min-h-[320px]",
          scale > 1 ? (drag ? "cursor-grabbing" : "cursor-grab") : "cursor-default",
        )}
        onPointerDown={(ev) => {
          if (scale <= 1) return;
          ev.currentTarget.setPointerCapture(ev.pointerId);
          dragRef.current = { x: ev.clientX, y: ev.clientY, ox: offset.x, oy: offset.y };
          setDrag(true);
        }}
        onPointerMove={(ev) => {
          const d = dragRef.current;
          if (!d) return;
          setOffset({ x: d.ox + (ev.clientX - d.x), y: d.oy + (ev.clientY - d.y) });
        }}
        onPointerUp={(ev) => {
          dragRef.current = null;
          setDrag(false);
          try {
            ev.currentTarget.releasePointerCapture(ev.pointerId);
          } catch {
            // ignore
          }
        }}
        onDoubleClick={() => {
          if (scale === 1) zoomTo(2.5);
          else reset();
        }}
      >
        {failed ? (
          <div className="flex flex-col items-center gap-2 px-6 text-center">
            <CircleAlert className="size-8 text-red-300" />
            <p className="text-sm text-muted-foreground">This image could not be decoded.</p>
          </div>
        ) : (
          <img
            src={mediaUrl(root, entry.rel)}
            alt={effectiveName(entry)}
            draggable={false}
            onError={() => setFailed(true)}
            className={cn("max-h-full max-w-full select-none object-contain", !drag && "transition-transform duration-150")}
            style={{ transform: `translate(${offset.x}px, ${offset.y}px) scale(${scale}) rotate(${rotate}deg)` }}
          />
        )}

        {canGallery && (
          <>
            <button
              type="button"
              onClick={(ev) => {
                ev.stopPropagation();
                go(-1);
              }}
              className="absolute left-2 top-1/2 grid size-11 -translate-y-1/2 place-items-center rounded-full border border-white/10 bg-black/60 text-white backdrop-blur transition-colors hover:bg-black/85"
              aria-label="Previous image"
            >
              <ChevronLeft className="size-5" />
            </button>
            <button
              type="button"
              onClick={(ev) => {
                ev.stopPropagation();
                go(1);
              }}
              className="absolute right-2 top-1/2 grid size-11 -translate-y-1/2 place-items-center rounded-full border border-white/10 bg-black/60 text-white backdrop-blur transition-colors hover:bg-black/85"
              aria-label="Next image"
            >
              <ChevronRight className="size-5" />
            </button>
            <div className="absolute right-4 top-3 rounded-full border border-white/10 bg-black/55 px-2.5 py-1 text-[11px] font-medium tabular-nums text-white/90 backdrop-blur">
              {index + 1} / {gallery.length}
            </div>
          </>
        )}

        <div
          className="absolute inset-x-2 bottom-2 flex max-w-[calc(100%-1rem)] flex-wrap items-center justify-center gap-0.5 rounded-2xl border border-white/10 bg-black/75 p-1 text-white shadow-xl backdrop-blur-md sm:inset-x-auto sm:bottom-4 sm:left-1/2 sm:-translate-x-1/2 sm:flex-nowrap sm:p-1.5"
          onPointerDown={(ev) => ev.stopPropagation()}
          onDoubleClick={(ev) => ev.stopPropagation()}
        >
          <button type="button" onClick={() => zoomBy(0.8)} className="grid size-11 place-items-center rounded-full transition-colors hover:bg-white/15 sm:size-9" aria-label="Zoom out">
            <ZoomOut className="size-4" />
          </button>
          <span className="min-w-12 text-center text-xs font-medium tabular-nums sm:min-w-14">{Math.round(scale * 100)}%</span>
          <button type="button" onClick={() => zoomBy(1.25)} className="grid size-11 place-items-center rounded-full transition-colors hover:bg-white/15 sm:size-9" aria-label="Zoom in">
            <ZoomIn className="size-4" />
          </button>
          <span className="mx-1 hidden h-5 w-px bg-white/15 sm:block" />
          <button type="button" onClick={() => setRotate((r) => r - 90)} className="grid size-11 place-items-center rounded-full transition-colors hover:bg-white/15 sm:size-9" aria-label="Rotate left">
            <RotateCcw className="size-4" />
          </button>
          <button type="button" onClick={() => setRotate((r) => r + 90)} className="grid size-11 place-items-center rounded-full transition-colors hover:bg-white/15 sm:size-9" aria-label="Rotate right">
            <RotateCw className="size-4" />
          </button>
          <span className="mx-1 hidden h-5 w-px bg-white/15 sm:block" />
          <button type="button" onClick={reset} className="min-h-11 rounded-full px-3 text-xs font-medium transition-colors hover:bg-white/15 sm:min-h-9 sm:px-2.5">
            Reset
          </button>
        </div>
      </div>
      <div className="flex flex-wrap items-center justify-between gap-2 border-t border-white/[0.06] bg-black/30 px-4 py-2 text-[11px] text-muted-foreground">
        <span>Scroll or use the zoom buttons · drag to pan · double-tap to toggle zoom</span>
        <span className="tabular-nums">
          {index + 1} of {gallery.length || 1}
        </span>
      </div>
    </div>
  );
}

function TextPreview({ root, rel, size }: { root: number; rel: string; size: number }) {
  const [text, setText] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const tooBig = size > 2 * 1024 * 1024;

  useEffect(() => {
    if (tooBig) return;
    let cancelled = false;
    setText(null);
    setError(null);
    fetch(mediaUrl(root, rel), { credentials: "same-origin" })
      .then(async (res) => {
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        return res.text();
      })
      .then((t) => {
        if (!cancelled) setText(t);
      })
      .catch((e) => {
        if (!cancelled) setError(e instanceof Error ? e.message : "Could not load the file");
      });
    return () => {
      cancelled = true;
    };
  }, [root, rel, tooBig]);

  if (tooBig) {
    return (
      <div className="glass flex flex-col items-center justify-center rounded-2xl px-6 py-14 text-center">
        <FileIcon className="size-8 text-muted-foreground" />
        <p className="mt-3 text-sm text-muted-foreground">This text file is too large to preview (over 2 MB). Download it to view the contents.</p>
      </div>
    );
  }
  if (error) {
    return (
      <div className="glass flex flex-col items-center justify-center rounded-2xl px-6 py-14 text-center">
        <CircleAlert className="size-7 text-red-300" />
        <p className="mt-3 text-sm text-muted-foreground">Could not load the file: {error}</p>
      </div>
    );
  }
  if (text === null) {
    return (
      <div className="glass flex items-center justify-center gap-2 rounded-2xl px-6 py-14 text-sm text-muted-foreground">
        <Loader2 className="size-4 animate-spin" /> Loading preview…
      </div>
    );
  }
  return (
    <pre className="glass max-h-[70vh] overflow-auto whitespace-pre-wrap break-words rounded-2xl p-4 font-mono text-[12.5px] leading-relaxed text-slate-200 sm:p-5">
      {text || " "}
    </pre>
  );
}

export function ViewerPage({ root, path }: { root: number; path: string }) {
  const [entry, setEntry] = useState<Entry | null>(null);
  const [siblings, setSiblings] = useState<Entry[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const parent = parentOf(path);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const l = await api.list(root, parent);
      const found = l.entries.find((e) => e.rel === path) ?? null;
      setSiblings(l.entries);
      setEntry(found);
      setError(found ? null : "The file was not found. It may have been moved, renamed or deleted.");
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Failed to load this file");
      setEntry(null);
    } finally {
      setLoading(false);
    }
  }, [root, parent, path]);

  useEffect(() => {
    void load();
  }, [load]);

  const effective = entry ? effectiveName(entry) : baseName(path);
  const category: FileCategory = categoryOf(effective);

  const gallery = useMemo(
    () =>
      siblings.filter(
        (s) => !s.is_dir && s.kind !== "incomplete" && s.kind !== "symlink" && categoryOf(effectiveName(s)) === "image",
      ),
    [siblings],
  );
  const imageIndex = gallery.findIndex((g) => g.rel === path);

  const subtitleRefs: SubtitleRef[] = useMemo(
    () =>
      siblings
        .filter((s) => !s.is_dir && s.kind !== "incomplete" && s.kind !== "symlink" && isSubtitle(effectiveName(s)))
        .map((s) => ({ rel: s.rel, name: s.name })),
    [siblings],
  );

  const backHref = filesHash(root, parent);

  if (loading) {
    return (
      <div className="mx-auto w-full max-w-6xl px-4 py-6 sm:px-6 lg:px-8">
        <Skeleton className="h-8 w-48" />
        <Skeleton className="mt-4 h-5 w-72" />
        <Skeleton className="mt-6 aspect-video w-full rounded-2xl" />
      </div>
    );
  }

  if (!entry || error) {
    return (
      <div className="mx-auto w-full max-w-6xl px-4 py-6 sm:px-6 lg:px-8">
        <Button variant="ghost" size="sm" asChild className="mb-4 -ml-2 text-muted-foreground">
          <a href={backHref}>
            <ChevronLeft className="size-4" /> Back to folder
          </a>
        </Button>
        <div className="glass flex flex-col items-center justify-center rounded-2xl px-6 py-16 text-center">
          <div className="grid size-12 place-items-center rounded-2xl bg-destructive/12 text-red-300">
            <CircleAlert className="size-6" />
          </div>
          <h1 className="mt-4 text-base font-medium">File unavailable</h1>
          <p className="mt-1.5 max-w-md text-sm text-muted-foreground">{error ?? "The file could not be found."}</p>
          <Button variant="brand" size="sm" className="mt-5" asChild>
            <a href={backHref}>Back to folder</a>
          </Button>
        </div>
      </div>
    );
  }

  if (entry.is_dir) {
    return (
      <div className="mx-auto w-full max-w-6xl px-4 py-6 sm:px-6 lg:px-8">
        <div className="glass flex flex-col items-center justify-center rounded-2xl px-6 py-16 text-center">
          <h1 className="text-base font-medium">This is a folder</h1>
          <p className="mt-1.5 text-sm text-muted-foreground">Open it in the file manager to see its contents.</p>
          <Button variant="brand" size="sm" className="mt-5" asChild>
            <a href={filesHash(root, entry.rel)}>Open folder</a>
          </Button>
        </div>
      </div>
    );
  }

  const mediaSrc = mediaUrl(root, entry.rel);

  let stage: React.ReactNode;
  switch (category) {
    case "video":
      stage = <VideoPlayer root={root} rel={entry.rel} title={effective} subtitles={subtitleRefs} />;
      break;
    case "audio":
      stage = <AudioPlayer root={root} rel={entry.rel} title={effective} />;
      break;
    case "image":
      stage = <ImageStage root={root} entry={entry} gallery={gallery.length > 0 ? gallery : [entry]} index={imageIndex >= 0 ? imageIndex : 0} />;
      break;
    case "pdf":
      stage = (
        <div className="overflow-hidden rounded-2xl border border-white/10 bg-white/5">
          <iframe title={effective} src={mediaSrc} className="h-[min(76vh,720px)] min-h-[260px] w-full bg-white sm:min-h-[420px]" />
          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-white/[0.06] bg-black/30 px-4 py-2 text-[11px] text-muted-foreground">
            <span>PDF preview · if it does not load, open it in a new tab or download it.</span>
            <a href={mediaSrc} target="_blank" rel="noopener noreferrer" className="text-brand hover:underline">
              Open in new tab
            </a>
          </div>
        </div>
      );
      break;
    case "text":
      stage = <TextPreview root={root} rel={entry.rel} size={entry.size} />;
      break;
    default:
      stage = (
        <div className="glass flex flex-col items-center justify-center rounded-2xl px-6 py-16 text-center">
          <div className="grid size-14 place-items-center rounded-2xl bg-white/5 text-muted-foreground">
            <FileIcon className="size-7" />
          </div>
          <h2 className="mt-4 text-base font-medium">Preview isn&apos;t available for this file type</h2>
          <p className="mt-1.5 max-w-sm text-sm leading-relaxed text-muted-foreground">
            {effective} can still be downloaded{entry.kind === "encrypted" ? " — encrypted files are decrypted in memory while downloading." : "."}
          </p>
          <Button variant="brand" size="sm" className="mt-5 max-w-full whitespace-normal break-all" asChild>
            <a href={downloadUrl(root, entry.rel)}>
              <Download className="size-4 shrink-0" /> Download {effective}
            </a>
          </Button>
        </div>
      );
  }

  const plainMime = entry.kind === "encrypted" ? null : entry.mime;

  return (
    <div className="mx-auto w-full max-w-6xl px-4 py-6 sm:px-6 lg:px-8">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <Button variant="ghost" size="sm" asChild className="-ml-2 text-muted-foreground hover:text-foreground">
          <a href={backHref}>
            <ChevronLeft className="size-4" /> Back to {parent ? baseName(parent) : "root"}
          </a>
        </Button>
        <div className="flex items-center gap-2">
          <Button
            variant="outline"
            size="sm"
            className="min-w-11 border-white/10 bg-white/[0.02] px-3"
            asChild
            aria-label="Open in new tab"
            title="Open in new tab"
          >
            <a href={mediaSrc} target="_blank" rel="noopener noreferrer">
              <ExternalLink className="size-3.5" /> <span className="hidden sm:inline">Open in new tab</span>
            </a>
          </Button>
          <Button variant="brand" size="sm" asChild>
            <a href={downloadUrl(root, entry.rel)}>
              <Download className="size-3.5" /> Download
            </a>
          </Button>
        </div>
      </div>

      <div className="mt-4 flex flex-wrap items-center gap-2">
        <h1 className="min-w-0 max-w-full truncate text-xl font-semibold tracking-tight sm:text-2xl" title={effective}>
          {effective}
        </h1>
        {entry.kind === "encrypted" && (
          <span className="flex shrink-0 items-center gap-1 rounded-md border border-brand/25 bg-brand/10 px-2 py-0.5 text-[11px] font-semibold text-brand">
            <Lock className="size-3" /> Encrypted · .amo
          </span>
        )}
      </div>
      <p className="mt-1 text-xs text-muted-foreground">
        {formatBytes(entry.size)} · {category === "other" ? "File" : category.toUpperCase()} · modified {formatDate(entry.modified)}
        {entry.kind === "encrypted" && " · decrypted in RAM while streaming"}
      </p>

      <div className="mt-5">{stage}</div>

      {category === "video" && entry.kind === "encrypted" && (
        <p className="mt-3 text-xs leading-relaxed text-muted-foreground">
          Seeking reads only the encrypted chunks covering the requested byte range; each chunk is authenticated with XChaCha20-Poly1305 or AES-256-GCM
          (auto-detected from the .amo header) before a single frame reaches the player. Nothing is written to disk in plaintext.
        </p>
      )}

      <div className="glass mt-6 grid gap-x-8 gap-y-4 rounded-2xl p-5 sm:grid-cols-2 lg:grid-cols-3">
        <div>
          <div className="text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">File name</div>
          <div className="mt-1 break-all text-sm">{effective}</div>
        </div>
        <div>
          <div className="text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">On disk</div>
          <div className="mt-1 break-all font-mono text-xs">{entry.name}</div>
        </div>
        <div>
          <div className="text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">Type</div>
          <div className="mt-1 break-all text-sm">
            {entry.kind === "encrypted" ? "AMO container (cipher recorded in header)" : plainMime || "application/octet-stream"}
          </div>
        </div>
        <div>
          <div className="text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">Stored size</div>
          <div className="mt-1 text-sm tabular-nums">{formatBytes(entry.size)}</div>
        </div>
        <div>
          <div className="text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">Last modified</div>
          <div className="mt-1 text-sm">{formatDate(entry.modified)}</div>
        </div>
        <div>
          <div className="text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">Location</div>
          <div className="mt-1 break-all font-mono text-xs">{parent ? `/${parent}/${entry.name}` : `/${entry.name}`}</div>
        </div>
      </div>
    </div>
  );
}
