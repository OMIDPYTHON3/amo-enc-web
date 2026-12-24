import { Fragment, useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import {
  ArrowUpDown,
  Check,
  ChevronDown,
  ChevronRight,
  CircleAlert,
  Copy,
  Download,
  Eye,
  File as FileIcon,
  FileArchive,
  FileImage,
  FileMusic,
  FileText,
  FileVideo,
  FileWarning,
  Folder,
  FolderOpen,
  FolderPlus,
  HardDrive,
  LayoutGrid,
  Link2,
  List,
  Loader2,
  Lock,
  MoreHorizontal,
  Pencil,
  RefreshCw,
  Search,
  Trash2,
  Unlock,
  Upload,
  X,
} from "lucide-react";
import { toast } from "sonner";
import { api, ApiError, downloadUrl, mediaUrl, type Entry, type Job, type Listing, type RootInfo } from "@/lib/api";
import { filesHash, navigate, viewHash } from "@/lib/router";
import { categoryColor, categoryOf, effectiveName } from "@/lib/filekind";
import { cn, copyText, formatBytes, formatDate, timeAgo } from "@/lib/utils";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Progress } from "@/components/ui/progress";
import { Skeleton } from "@/components/ui/skeleton";
import {
  ContextMenu,
  ContextMenuContent,
  ContextMenuItem,
  ContextMenuSeparator,
  ContextMenuTrigger,
} from "@/components/ui/context-menu";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";

type SortKey = "name" | "size" | "modified" | "type";
type SortDir = "asc" | "desc";
type FilterKey = "all" | "folders" | "encrypted" | "plain" | "media" | "incomplete";
type ActionKey = "open" | "download" | "encrypt" | "decrypt" | "rename" | "delete" | "copy";
type UploadItem = {
  id: number;
  name: string;
  size: number;
  loaded: number;
  status: "uploading" | "done" | "error";
  error?: string;
};

const FILTERS: { key: FilterKey; label: string }[] = [
  { key: "all", label: "All" },
  { key: "folders", label: "Folders" },
  { key: "encrypted", label: "Encrypted" },
  { key: "plain", label: "Plain" },
  { key: "media", label: "Media" },
  { key: "incomplete", label: "Incomplete" },
];

const SORT_LABELS: Record<SortKey, string> = { name: "Name", size: "Size", modified: "Modified", type: "Type" };

function readPref<T extends string>(key: string, fallback: T, allowed: readonly T[]): T {
  try {
    const v = localStorage.getItem(key);
    if (v && (allowed as readonly string[]).includes(v)) return v as T;
  } catch {
    // storage unavailable
  }
  return fallback;
}

function isMediaEntry(e: Entry): boolean {
  if (e.is_dir) return false;
  const cat = categoryOf(effectiveName(e));
  return cat === "video" || cat === "audio" || cat === "image" || cat === "pdf";
}

function typeLabel(e: Entry): string {
  if (e.is_dir) return "Folder";
  if (e.kind === "encrypted") return "Encrypted (.amo)";
  if (e.kind === "incomplete") return "Incomplete temp file";
  if (e.kind === "symlink") return "Symbolic link";
  switch (categoryOf(effectiveName(e))) {
    case "video":
      return "Video";
    case "audio":
      return "Audio";
    case "image":
      return "Image";
    case "pdf":
      return "PDF document";
    case "text":
      return "Text";
    case "archive":
      return "Archive";
    default: {
      const sub = e.mime.split("/")[1];
      return sub ? sub.toUpperCase() : "File";
    }
  }
}

function EntryGlyph({ e, className }: { e: Entry; className?: string }) {
  const cls = cn("size-5", className);
  if (e.kind === "directory") return <Folder className={cls} strokeWidth={1.8} />;
  if (e.kind === "symlink") return <Link2 className={cls} />;
  if (e.kind === "incomplete") return <FileWarning className={cls} />;
  switch (categoryOf(effectiveName(e))) {
    case "video":
      return <FileVideo className={cls} />;
    case "audio":
      return <FileMusic className={cls} />;
    case "image":
      return <FileImage className={cls} />;
    case "pdf":
      return <FileText className={cls} />;
    case "text":
      return <FileText className={cls} />;
    case "archive":
      return <FileArchive className={cls} />;
    default:
      return e.kind === "encrypted" ? <Lock className={cls} /> : <FileIcon className={cls} />;
  }
}

function toneOf(e: Entry): string {
  if (e.kind === "directory") return categoryColor("folder");
  if (e.kind === "incomplete") return categoryColor("incomplete");
  if (e.kind === "symlink") return categoryColor("symlink");
  return categoryColor(categoryOf(effectiveName(e)));
}

function Thumb({ root, e }: { root: number; e: Entry }) {
  const [failed, setFailed] = useState(false);
  const cat = categoryOf(effectiveName(e));
  if (cat === "image" && !failed && e.size <= 25 * 1024 * 1024) {
    return (
      <img
        src={mediaUrl(root, e.rel)}
        alt=""
        loading="lazy"
        draggable={false}
        onError={() => setFailed(true)}
        className="size-full object-cover transition-transform duration-300 group-hover:scale-[1.03]"
      />
    );
  }
  return (
    <div className={cn("grid size-14 place-items-center rounded-2xl", toneOf(e))}>
      <EntryGlyph e={e} className="size-7" />
    </div>
  );
}

function CheckBox({ checked, onToggle, className }: { checked: boolean; onToggle: (ev: React.MouseEvent) => void; className?: string }) {
  return (
    <button
      type="button"
      onClick={onToggle}
      onDoubleClick={(ev) => ev.stopPropagation()}
      aria-label={checked ? "Deselect" : "Select"}
      aria-pressed={checked}
      className={cn(
        "grid size-11 shrink-0 place-items-center rounded-lg outline-none transition-colors focus-visible:ring-2 focus-visible:ring-brand/50",
        className,
      )}
    >
      <span
        className={cn(
          "grid size-5 place-items-center rounded-md border transition-all",
          checked ? "border-brand bg-brand text-brand-foreground" : "border-white/25 bg-black/35 text-transparent group-hover:border-white/50",
        )}
      >
        <Check className="size-3.5" strokeWidth={3} />
      </span>
    </button>
  );
}

type MenuDef = { key: ActionKey; label: string; icon: ReactNode; destructive?: boolean; sepBefore?: boolean };

export function FilesPage({ root: rootProp, path = "" }: { root?: number; path?: string }) {
  const [roots, setRoots] = useState<RootInfo[] | null>(null);
  const [listing, setListing] = useState<Listing | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [selected, setSelected] = useState<Set<string>>(new Set());
  const lastIndex = useRef<number | null>(null);

  const [view, setView] = useState<"grid" | "list">(() => readPref("amo.view", "grid", ["grid", "list"] as const));
  const [sortKey, setSortKey] = useState<SortKey>(() => readPref("amo.sortKey", "name", ["name", "size", "modified", "type"] as const));
  const [sortDir, setSortDir] = useState<SortDir>(() => readPref("amo.sortDir", "asc", ["asc", "desc"] as const));
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState<FilterKey>("all");

  const [job, setJob] = useState<Job | null>(null);
  const [uploads, setUploads] = useState<UploadItem[]>([]);
  const uploadSeq = useRef(0);
  const [dragging, setDragging] = useState(false);
  const dragDepth = useRef(0);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const [newFolderOpen, setNewFolderOpen] = useState(false);
  const [newFolderName, setNewFolderName] = useState("");
  const [renameTarget, setRenameTarget] = useState<Entry | null>(null);
  const [renameName, setRenameName] = useState("");
  const [deleteTargets, setDeleteTargets] = useState<Entry[] | null>(null);
  const [dialogBusy, setDialogBusy] = useState(false);

  useEffect(() => {
    try {
      localStorage.setItem("amo.view", view);
      localStorage.setItem("amo.sortKey", sortKey);
      localStorage.setItem("amo.sortDir", sortDir);
    } catch {
      // storage unavailable
    }
  }, [view, sortKey, sortDir]);

  // Load roots once.
  useEffect(() => {
    let cancelled = false;
    api
      .roots()
      .then((r) => {
        if (!cancelled) setRoots(r);
      })
      .catch((e) => {
        if (cancelled) return;
        setRoots([]);
        setError(e instanceof ApiError ? e.message : "Failed to load roots");
      });
    return () => {
      cancelled = true;
    };
  }, []);

  // Default to the first root when the URL has no root.
  useEffect(() => {
    if (roots && roots.length > 0 && rootProp === undefined) {
      navigate(filesHash(roots[0].index, ""));
    }
  }, [roots, rootProp]);

  const activeRoot = rootProp ?? roots?.[0]?.index ?? 0;
  const currentRoot = roots?.find((r) => r.index === activeRoot) ?? null;
  const rootReady = roots !== null && roots.some((r) => r.index === activeRoot);

  const requestSeq = useRef(0);
  const refreshListing = useCallback(
    async (showSpinner = true) => {
      if (!roots || !roots.some((r) => r.index === activeRoot)) return;
      const seq = ++requestSeq.current;
      if (showSpinner) setLoading(true);
      try {
        const l = await api.list(activeRoot, path);
        if (seq !== requestSeq.current) return;
        setListing(l);
        setError(null);
      } catch (e) {
        if (seq !== requestSeq.current) return;
        setListing(null);
        setError(e instanceof ApiError ? e.message : "Failed to load this folder");
      } finally {
        if (seq === requestSeq.current) setLoading(false);
      }
    },
    [activeRoot, path, roots],
  );

  // Load directory whenever root/path/roots change.
  useEffect(() => {
    setSelected(new Set());
    lastIndex.current = null;
    setQuery("");
    setFilter("all");
    setListing(null);
    if (roots && roots.some((r) => r.index === activeRoot)) {
      void refreshListing(true);
    } else if (roots && roots.length > 0) {
      setLoading(false);
      setError("This root is no longer configured.");
    } else if (roots && roots.length === 0) {
      setLoading(false);
    }
  }, [activeRoot, path, roots, refreshListing]);

  const jobRunning = job?.status === "running";

  // Poll the active job until it finishes.
  const jobId = jobRunning ? job?.id : null;
  useEffect(() => {
    if (!jobId) return;
    let stopped = false;
    async function tick() {
      try {
        const j = await api.job(jobId!);
        if (stopped) return;
        setJob(j);
        if (j.status !== "running") {
          const verb = j.kind === "encrypt" ? "Encrypted" : "Decrypted";
          if (j.status === "cancelled") {
            toast.message("Job cancelled", { description: `${j.succeeded} succeeded, ${j.failed} failed before stopping.` });
          } else if (j.failed > 0) {
            toast.warning(`${verb} ${j.succeeded} of ${j.total} item${j.total === 1 ? "" : "s"}`, {
              description: j.errors[0] ?? `${j.failed} item(s) failed`,
            });
          } else if (j.succeeded === 0) {
            toast.info("Nothing was processed");
          } else {
            toast.success(`${verb} ${j.succeeded} file${j.succeeded === 1 ? "" : "s"}`, {
              description: j.kind === "encrypt" ? "Every container was verified before the original was removed." : "Plaintext was verified before the container was removed.",
            });
          }
          void refreshListing(false);
        }
      } catch (e) {
        if (stopped) return;
        toast.error("Lost track of the job", { description: e instanceof ApiError ? e.message : "Unknown error" });
        setJob((prev) => (prev ? { ...prev, status: "error" } : prev));
      }
    }
    const timer = window.setInterval(() => void tick(), 450);
    void tick();
    return () => {
      stopped = true;
      window.clearInterval(timer);
    };
  }, [jobId, refreshListing]);

  const visible = useMemo(() => {
    const list = (listing?.entries ?? []).filter((e) => {
      if (query.trim()) {
        const q = query.trim().toLowerCase();
        const hay = `${e.name} ${e.original_name ?? ""}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      switch (filter) {
        case "folders":
          return e.is_dir;
        case "encrypted":
          return e.kind === "encrypted";
        case "plain":
          return e.kind === "plain";
        case "media":
          return isMediaEntry(e);
        case "incomplete":
          return e.kind === "incomplete";
        default:
          return true;
      }
    });
    const dir = sortDir === "asc" ? 1 : -1;
    return list.sort((a, b) => {
      if (a.is_dir !== b.is_dir) return a.is_dir ? -1 : 1;
      let cmp = 0;
      switch (sortKey) {
        case "name":
          cmp = a.name.localeCompare(b.name, undefined, { numeric: true, sensitivity: "base" });
          break;
        case "size":
          cmp = a.size - b.size;
          break;
        case "modified":
          cmp = a.modified - b.modified;
          break;
        case "type": {
          const ta = a.is_dir ? "" : categoryOf(effectiveName(a));
          const tb = b.is_dir ? "" : categoryOf(effectiveName(b));
          cmp = ta.localeCompare(tb) || a.name.localeCompare(b.name);
          break;
        }
      }
      return cmp * dir || a.name.localeCompare(b.name);
    });
  }, [listing, query, filter, sortKey, sortDir]);

  const selectedEntries = useMemo(() => (listing?.entries ?? []).filter((e) => selected.has(e.rel)), [listing, selected]);

  function joinRel(dir: string, name: string): string {
    return dir ? `${dir}/${name}` : name;
  }

  function go(rel: string) {
    navigate(filesHash(activeRoot, rel));
  }

  function openEntry(e: Entry) {
    if (e.is_dir || e.kind === "directory") {
      go(e.rel);
      return;
    }
    if (e.kind === "symlink") {
      toast.error("Symlinks cannot be opened", { description: "The server never follows symbolic links." });
      return;
    }
    if (e.kind === "incomplete") {
      toast.info("Incomplete temporary file", { description: "This is a leftover from an interrupted operation. Review it in Recovery." });
      return;
    }
    navigate(viewHash(activeRoot, e.rel));
  }

  function downloadEntry(e: Entry) {
    if (e.is_dir) return;
    const a = document.createElement("a");
    a.href = downloadUrl(activeRoot, e.rel);
    a.rel = "noopener";
    document.body.appendChild(a);
    a.click();
    a.remove();
  }

  async function startJob(kind: "encrypt" | "decrypt", targets: Entry[]) {
    if (!targets.length) return;
    if (jobRunning) {
      toast.info("A job is already running", { description: "Wait for it to finish or cancel it first." });
      return;
    }
    try {
      const res = await api.startJob(
        kind,
        activeRoot,
        targets.map((t) => t.rel),
      );
      setSelected(new Set());
      setJob({
        id: res.job,
        kind,
        status: "running",
        done: 0,
        total: res.total,
        current: "",
        errors: [],
        succeeded: 0,
        failed: 0,
      });
    } catch (e) {
      const msg = e instanceof ApiError ? e.message : "Could not start the job";
      if (/nothing to process/i.test(msg)) {
        toast.info(`Nothing to ${kind}`, {
          description: kind === "encrypt" ? "Only plain files can be encrypted (already-encrypted files and temp files are skipped)." : "Only encrypted .amo files can be decrypted.",
        });
      } else {
        toast.error("Could not start the job", { description: msg });
      }
    }
  }

  async function cancelJob() {
    if (!job) return;
    try {
      await api.cancelJob(job.id);
    } catch (e) {
      toast.error("Could not cancel", { description: e instanceof ApiError ? e.message : "Unknown error" });
    }
  }

  async function runAction(action: ActionKey, targets: Entry[]) {
    const single = targets.length === 1 ? targets[0] : null;
    switch (action) {
      case "open":
        if (single) openEntry(single);
        break;
      case "download":
        if (single && !single.is_dir) downloadEntry(single);
        break;
      case "encrypt":
        await startJob("encrypt", targets);
        break;
      case "decrypt":
        await startJob("decrypt", targets);
        break;
      case "rename":
        if (single) {
          setRenameTarget(single);
          setRenameName(single.name);
        }
        break;
      case "delete":
        setDeleteTargets(targets);
        break;
      case "copy":
        if (single) {
          const full = `${currentRoot?.path ?? ""}/${single.rel}`;
          const ok = await copyText(full);
          if (ok) toast.success("Path copied", { description: full });
          else toast.error("Could not copy to clipboard");
        }
        break;
    }
  }

  function menuFor(targets: Entry[]): MenuDef[] {
    const single = targets.length === 1 ? targets[0] : null;
    const out: MenuDef[] = [];
    if (single) {
      out.push({
        key: "open",
        label: single.is_dir ? "Open folder" : "Open",
        icon: single.is_dir ? <FolderOpen className="size-4" /> : <Eye className="size-4" />,
      });
    }
    if (single && !single.is_dir && single.kind !== "incomplete" && single.kind !== "symlink") {
      out.push({ key: "download", label: "Download", icon: <Download className="size-4" /> });
    }
    if (targets.some((t) => t.is_dir || t.kind === "plain")) {
      out.push({ key: "encrypt", label: targets.length > 1 ? "Encrypt selection" : "Encrypt", icon: <Lock className="size-4" /> });
    }
    if (targets.some((t) => t.is_dir || t.kind === "encrypted")) {
      out.push({ key: "decrypt", label: targets.length > 1 ? "Decrypt selection" : "Decrypt", icon: <Unlock className="size-4" /> });
    }
    if (single) out.push({ key: "rename", label: "Rename", icon: <Pencil className="size-4" /> });
    if (single) out.push({ key: "copy", label: "Copy full path", icon: <Copy className="size-4" /> });
    out.push({
      key: "delete",
      label: targets.length > 1 ? `Delete ${targets.length} items` : "Delete",
      icon: <Trash2 className="size-4" />,
      destructive: true,
      sepBefore: true,
    });
    return out;
  }

  function targetsFor(e: Entry): Entry[] {
    if (selected.has(e.rel)) {
      const all = (listing?.entries ?? []).filter((x) => selected.has(x.rel));
      return all.length > 0 ? all : [e];
    }
    return [e];
  }

  function renderContextMenu(targets: Entry[]) {
    return (
      <ContextMenuContent className="w-56 border-white/10 bg-[oklch(0.19_0.01_165)]/95 backdrop-blur-xl">
        {menuFor(targets).map((m) => (
          <Fragment key={m.key}>
            {m.sepBefore && <ContextMenuSeparator />}
            <ContextMenuItem variant={m.destructive ? "destructive" : "default"} onSelect={() => void runAction(m.key, targets)}>
              {m.icon} {m.label}
            </ContextMenuItem>
          </Fragment>
        ))}
      </ContextMenuContent>
    );
  }

  function renderDropdownMenu(targets: Entry[]) {
    return (
      <DropdownMenuContent align="end" className="w-56 border-white/10 bg-[oklch(0.19_0.01_165)]/95 backdrop-blur-xl">
        {menuFor(targets).map((m) => (
          <Fragment key={m.key}>
            {m.sepBefore && <DropdownMenuSeparator />}
            <DropdownMenuItem variant={m.destructive ? "destructive" : "default"} onSelect={() => void runAction(m.key, targets)}>
              {m.icon} {m.label}
            </DropdownMenuItem>
          </Fragment>
        ))}
      </DropdownMenuContent>
    );
  }

  function handleItemClick(ev: React.MouseEvent, e: Entry, idx: number) {
    if (ev.shiftKey && lastIndex.current !== null) {
      const a = Math.min(lastIndex.current, idx);
      const b = Math.max(lastIndex.current, idx);
      const range = visible.slice(a, b + 1).map((x) => x.rel);
      setSelected((prev) => {
        const next = new Set(ev.metaKey || ev.ctrlKey ? prev : []);
        range.forEach((r) => next.add(r));
        return next;
      });
      return;
    }
    if (ev.metaKey || ev.ctrlKey) {
      setSelected((prev) => {
        const next = new Set(prev);
        if (next.has(e.rel)) next.delete(e.rel);
        else next.add(e.rel);
        return next;
      });
      lastIndex.current = idx;
      return;
    }
    if (selected.size === 1 && selected.has(e.rel) && e.is_dir) {
      openEntry(e);
      return;
    }
    setSelected(new Set([e.rel]));
    lastIndex.current = idx;
  }

  function toggleChecked(e: Entry, ev: React.MouseEvent) {
    ev.stopPropagation();
    ev.preventDefault();
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(e.rel)) next.delete(e.rel);
      else next.add(e.rel);
      return next;
    });
  }

  function onContextMenuFor(e: Entry, idx: number) {
    if (!selected.has(e.rel)) {
      setSelected(new Set([e.rel]));
      lastIndex.current = idx;
    }
  }

  async function handleFiles(files: File[]) {
    if (files.length === 0) return;
    const items: UploadItem[] = files.map((f) => ({
      id: ++uploadSeq.current,
      name: f.name,
      size: f.size,
      loaded: 0,
      status: "uploading",
    }));
    setUploads((prev) => [...prev.filter((u) => u.status === "uploading" || u.status === "error"), ...items]);
    let ok = 0;
    for (let i = 0; i < files.length; i++) {
      const file = files[i];
      const item = items[i];
      try {
        const handle = api.uploadFile(activeRoot, path, file, (loaded) => {
          setUploads((prev) => prev.map((u) => (u.id === item.id ? { ...u, loaded } : u)));
        });
        await handle.promise;
        ok += 1;
        setUploads((prev) => prev.map((u) => (u.id === item.id ? { ...u, loaded: file.size, status: "done" } : u)));
      } catch (e) {
        const msg = e instanceof ApiError ? e.message : "Upload failed";
        setUploads((prev) => prev.map((u) => (u.id === item.id ? { ...u, status: "error", error: msg } : u)));
        toast.error(`Upload failed: ${file.name}`, { description: msg });
      }
    }
    if (ok > 0) {
      toast.success(`Uploaded ${ok} file${ok === 1 ? "" : "s"}`, { description: path ? `Saved to /${path}` : "Saved to the root folder" });
      await refreshListing(false);
    }
    window.setTimeout(() => {
      setUploads((prev) => prev.filter((u) => u.status !== "done"));
    }, 5000);
  }

  async function createFolder() {
    const name = newFolderName.trim();
    if (!name || name.includes("/") || name === "." || name === "..") {
      toast.error("Enter a valid folder name (no slashes)");
      return;
    }
    setDialogBusy(true);
    try {
      await api.mkdir(activeRoot, joinRel(path, name));
      toast.success(`Created folder ${name}`);
      setNewFolderOpen(false);
      setNewFolderName("");
      await refreshListing(false);
    } catch (e) {
      toast.error("Could not create folder", { description: e instanceof ApiError ? e.message : "Unknown error" });
    } finally {
      setDialogBusy(false);
    }
  }

  async function doRename() {
    if (!renameTarget) return;
    const name = renameName.trim();
    if (!name || name.includes("/") || name === "." || name === "..") {
      toast.error("Enter a valid name (no slashes)");
      return;
    }
    if (name === renameTarget.name) {
      setRenameTarget(null);
      return;
    }
    setDialogBusy(true);
    try {
      await api.rename(activeRoot, renameTarget.rel, name);
      toast.success(`Renamed to ${name}`);
      setRenameTarget(null);
      setSelected(new Set());
      await refreshListing(false);
    } catch (e) {
      toast.error("Could not rename", { description: e instanceof ApiError ? e.message : "Unknown error" });
    } finally {
      setDialogBusy(false);
    }
  }

  async function doDelete() {
    if (!deleteTargets || deleteTargets.length === 0) return;
    setDialogBusy(true);
    let removed = 0;
    let firstError: string | null = null;
    for (const t of deleteTargets) {
      try {
        await api.remove(activeRoot, t.rel);
        removed += 1;
      } catch (e) {
        firstError ??= e instanceof ApiError ? e.message : "Delete failed";
      }
    }
    setDialogBusy(false);
    setDeleteTargets(null);
    if (removed > 0) {
      toast.success(`Deleted ${removed} item${removed === 1 ? "" : "s"}`);
      setSelected(new Set());
      await refreshListing(false);
    }
    if (firstError) toast.error("Some items could not be deleted", { description: firstError });
  }

  // Keyboard shortcuts: Esc clears, Ctrl/Cmd+A selects all, Delete removes, Enter opens.
  useEffect(() => {
    function onKey(ev: KeyboardEvent) {
      const t = ev.target as HTMLElement | null;
      if (t && (t.tagName === "INPUT" || t.tagName === "TEXTAREA" || t.isContentEditable)) return;
      if (ev.key === "Escape") {
        setSelected(new Set());
      } else if ((ev.metaKey || ev.ctrlKey) && ev.key.toLowerCase() === "a") {
        ev.preventDefault();
        setSelected(new Set(visible.map((e) => e.rel)));
      } else if (ev.key === "Delete" && selected.size > 0) {
        const targets = (listing?.entries ?? []).filter((e) => selected.has(e.rel));
        if (targets.length) setDeleteTargets(targets);
      } else if (ev.key === "Enter" && selected.size === 1) {
        const rel = [...selected][0];
        const e = (listing?.entries ?? []).find((x) => x.rel === rel);
        if (e) openEntry(e);
      }
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  });

  const segments = path ? path.split("/").filter(Boolean) : [];
  const isRootEmpty = roots !== null && roots.length === 0;
  const entriesEmpty = listing !== null && listing.entries.length === 0;
  const noMatches = listing !== null && listing.entries.length > 0 && visible.length === 0;
  const hasActiveFilters = query.trim().length > 0 || filter !== "all";
  const uploadBusy = uploads.some((u) => u.status === "uploading");

  function crumbs(): { label: string; rel: string }[] {
    const out: { label: string; rel: string }[] = [];
    let acc = "";
    for (const s of segments) {
      acc = acc ? `${acc}/${s}` : s;
      out.push({ label: s, rel: acc });
    }
    return out;
  }

  return (
    <div
      className="relative mx-auto flex min-h-full w-full max-w-7xl flex-col px-4 py-6 sm:px-6 lg:px-8"
      onDragEnter={(ev) => {
        if (!ev.dataTransfer.types.includes("Files")) return;
        ev.preventDefault();
        dragDepth.current += 1;
        setDragging(true);
      }}
      onDragOver={(ev) => {
        if (ev.dataTransfer.types.includes("Files")) ev.preventDefault();
      }}
      onDragLeave={(ev) => {
        if (!ev.dataTransfer.types.includes("Files")) return;
        dragDepth.current = Math.max(0, dragDepth.current - 1);
        if (dragDepth.current === 0) setDragging(false);
      }}
      onDrop={(ev) => {
        ev.preventDefault();
        dragDepth.current = 0;
        setDragging(false);
        const files = Array.from(ev.dataTransfer.files);
        if (files.length > 0) void handleFiles(files);
      }}
    >
      <input
        ref={fileInputRef}
        type="file"
        multiple
        className="hidden"
        onChange={(ev) => {
          const files = Array.from(ev.target.files ?? []);
          ev.target.value = "";
          void handleFiles(files);
        }}
      />

      {dragging && (
        <div className="pointer-events-none fixed inset-0 z-40 flex items-center justify-center bg-background/70 p-6 backdrop-blur-sm">
          <div className="flex max-w-md flex-col items-center gap-3 rounded-2xl border-2 border-dashed border-brand/60 bg-brand/10 px-10 py-10 text-center shadow-2xl">
            <div className="grid size-14 place-items-center rounded-2xl bg-brand/15 text-brand">
              <Upload className="size-7" />
            </div>
            <div className="text-lg font-medium">Drop files to upload</div>
            <div className="text-sm text-muted-foreground">
              Saved to {path ? <span className="font-mono text-foreground">/{path}</span> : "this folder"}. Existing files are never overwritten.
            </div>
          </div>
        </div>
      )}

      {/* Page header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight sm:text-[28px]">Files</h1>
          <p className="mt-1 text-sm text-muted-foreground">Browse, upload, encrypt and decrypt files in place.</p>
        </div>
        <div className="flex items-center gap-1.5">
          <div className="flex items-center rounded-lg border border-white/10 bg-white/[0.02] p-0.5">
            <button
              type="button"
              onClick={() => setView("grid")}
              aria-label="Grid view"
              aria-pressed={view === "grid"}
              className={cn("grid size-11 place-items-center rounded-md transition-colors lg:size-9", view === "grid" ? "bg-white/10 text-foreground" : "text-muted-foreground hover:text-foreground")}
            >
              <LayoutGrid className="size-4" />
            </button>
            <button
              type="button"
              onClick={() => setView("list")}
              aria-label="List view"
              aria-pressed={view === "list"}
              className={cn("grid size-11 place-items-center rounded-md transition-colors lg:size-9", view === "list" ? "bg-white/10 text-foreground" : "text-muted-foreground hover:text-foreground")}
            >
              <List className="size-4" />
            </button>
          </div>

          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button
                variant="outline"
                size="sm"
                className="border-white/10 bg-white/[0.02] lg:h-9"
                aria-label={`Sort: ${SORT_LABELS[sortKey]} ${sortDir === "asc" ? "ascending" : "descending"}`}
              >
                <ArrowUpDown className="size-3.5" />
                <span className="hidden sm:inline">{SORT_LABELS[sortKey]}</span>
                <span className="text-muted-foreground">{sortDir === "asc" ? "↑" : "↓"}</span>
                <ChevronDown className="size-3.5 opacity-60" />
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end" className="w-48 border-white/10 bg-[oklch(0.19_0.01_165)]/95 backdrop-blur-xl">
              <DropdownMenuLabel>Sort by</DropdownMenuLabel>
              {(Object.keys(SORT_LABELS) as SortKey[]).map((k) => (
                <DropdownMenuItem key={k} onSelect={() => setSortKey(k)}>
                  <span className="flex-1">{SORT_LABELS[k]}</span>
                  {sortKey === k && <Check className="size-4 text-brand" />}
                </DropdownMenuItem>
              ))}
              <DropdownMenuSeparator />
              <DropdownMenuItem onSelect={() => setSortDir("asc")}>
                <span className="flex-1">Ascending</span>
                {sortDir === "asc" && <Check className="size-4 text-brand" />}
              </DropdownMenuItem>
              <DropdownMenuItem onSelect={() => setSortDir("desc")}>
                <span className="flex-1">Descending</span>
                {sortDir === "desc" && <Check className="size-4 text-brand" />}
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>

          <Button
            variant="outline"
            size="icon"
            className="border-white/10 bg-white/[0.02]"
            onClick={() => void refreshListing(true)}
            disabled={loading || !rootReady}
            aria-label="Refresh folder"
            title="Refresh"
          >
            <RefreshCw className={cn("size-4", loading && "animate-spin")} />
          </Button>
        </div>
      </div>

      {/* Root selector + breadcrumbs */}
      {!isRootEmpty && (
        <div className="glass mt-4 flex flex-wrap items-center gap-2 rounded-2xl p-2">
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button variant="outline" size="sm" className="max-w-[13rem] gap-2 border-white/10 bg-black/25 lg:h-9">
                <HardDrive className="size-3.5 shrink-0 text-brand" />
                <span className="truncate">{currentRoot?.name ?? (rootProp === undefined ? "Loading…" : `root ${activeRoot}`)}</span>
                <ChevronDown className="size-3.5 shrink-0 opacity-60" />
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="start" className="w-72 border-white/10 bg-[oklch(0.19_0.01_165)]/95 backdrop-blur-xl">
              <DropdownMenuLabel>Allowed roots</DropdownMenuLabel>
              {roots?.map((r) => (
                <DropdownMenuItem key={r.index} onSelect={() => navigate(filesHash(r.index, ""))} className="gap-2.5">
                  <Folder className="size-4 shrink-0 text-amber-300" />
                  <div className="min-w-0 flex-1">
                    <div className="truncate text-sm">{r.name}</div>
                    <div className="truncate font-mono text-[10px] text-muted-foreground">{r.path}</div>
                  </div>
                  {r.index === activeRoot && <Check className="size-4 shrink-0 text-brand" />}
                </DropdownMenuItem>
              ))}
            </DropdownMenuContent>
          </DropdownMenu>

          <div className="flex min-w-0 flex-1 items-center gap-0.5 overflow-x-auto scrollbar-none text-sm">
            <button
              type="button"
              onClick={() => go("")}
              className={cn(
                "shrink-0 rounded-md px-2 py-1 font-medium transition-colors",
                segments.length === 0 ? "text-foreground" : "text-muted-foreground hover:bg-white/5 hover:text-foreground",
              )}
            >
              {currentRoot?.name ?? "Root"}
            </button>
            {crumbs().map((c, i) => (
              <Fragment key={c.rel}>
                <ChevronRight className="size-3.5 shrink-0 text-muted-foreground/50" />
                <button
                  type="button"
                  onClick={() => go(c.rel)}
                  className={cn(
                    "max-w-[12rem] shrink-0 truncate rounded-md px-2 py-1 transition-colors",
                    i === segments.length - 1 ? "font-medium text-foreground" : "text-muted-foreground hover:bg-white/5 hover:text-foreground",
                  )}
                >
                  {c.label}
                </button>
              </Fragment>
            ))}
          </div>
        </div>
      )}

      {/* Toolbar */}
      {!isRootEmpty && (
        <div className="mt-3 flex flex-wrap items-center gap-2">
          <div className="relative min-w-[12rem] flex-1 sm:max-w-xs">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" />
            <Input
              value={query}
              onChange={(ev) => setQuery(ev.target.value)}
              placeholder="Search this folder…"
              className="h-11 border-white/10 bg-black/25 pl-9 pr-11 lg:h-9"
              aria-label="Search this folder"
            />
            {query && (
              <button
                type="button"
                onClick={() => setQuery("")}
                className="absolute right-0.5 top-1/2 grid size-11 -translate-y-1/2 place-items-center rounded-lg text-muted-foreground hover:bg-white/5 hover:text-foreground"
                aria-label="Clear search"
              >
                <X className="size-4" />
              </button>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-1">
            {FILTERS.map((f) => (
              <button
                key={f.key}
                type="button"
                onClick={() => setFilter(f.key)}
                className={cn(
                  "inline-flex min-h-11 items-center rounded-full border px-3 py-2 text-xs font-medium transition-colors lg:min-h-0 lg:px-2.5 lg:py-1",
                  filter === f.key
                    ? "border-brand/35 bg-brand/15 text-brand"
                    : "border-white/8 bg-white/[0.02] text-muted-foreground hover:border-white/15 hover:text-foreground",
                )}
              >
                {f.label}
              </button>
            ))}
          </div>

          <div className="ml-auto flex items-center gap-2">
            <Button
              variant="outline"
              size="sm"
              className="min-w-11 border-white/10 bg-white/[0.02] lg:h-9"
              onClick={() => { setNewFolderName(""); setNewFolderOpen(true); }}
              disabled={!rootReady || dialogBusy}
              aria-label="New folder"
              title="New folder"
            >
              <FolderPlus className="size-4" /> <span className="hidden sm:inline">New folder</span>
            </Button>
            <Button variant="brand" size="sm" className="lg:h-9" onClick={() => fileInputRef.current?.click()} disabled={!rootReady}>
              {uploadBusy ? <Loader2 className="size-4 animate-spin" /> : <Upload className="size-4" />}
              Upload
            </Button>
          </div>
        </div>
      )}

      {/* Job progress panel */}
      {job && (
        <div className="glass mt-4 rounded-2xl p-4">
          <div className="flex flex-wrap items-center gap-3">
            <div
              className={cn(
                "grid size-9 shrink-0 place-items-center rounded-xl",
                job.kind === "encrypt" ? "bg-brand/12 text-brand" : "bg-sky-500/12 text-sky-300",
              )}
            >
              {jobRunning ? <Loader2 className="size-4 animate-spin" /> : job.kind === "encrypt" ? <Lock className="size-4" /> : <Unlock className="size-4" />}
            </div>
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2 text-sm font-medium">
                <span>
                  {jobRunning
                    ? job.kind === "encrypt"
                      ? "Encrypting files…"
                      : "Decrypting files…"
                    : job.status === "cancelled"
                      ? "Job cancelled"
                      : job.status === "finished"
                        ? "Job finished"
                        : "Job interrupted"}
                </span>
                <span className="font-normal tabular-nums text-muted-foreground">
                  {job.done} / {job.total}
                </span>
                {job.failed > 0 && <span className="text-xs font-normal text-red-300">{job.failed} failed</span>}
              </div>
              <div className="truncate font-mono text-[11px] text-muted-foreground">
                {job.current || (jobRunning ? "Preparing…" : `${job.succeeded} succeeded${job.failed ? `, ${job.failed} failed` : ""}`)}
              </div>
            </div>
            {jobRunning ? (
              <Button variant="outline" size="sm" className="border-white/10" onClick={() => void cancelJob()}>
                Cancel
              </Button>
            ) : (
              <Button variant="ghost" size="icon-sm" onClick={() => setJob(null)} aria-label="Dismiss job status">
                <X className="size-4" />
              </Button>
            )}
          </div>
          <Progress value={job.total > 0 ? (job.done / job.total) * 100 : 0} className="mt-3 h-2 bg-white/6" />
          {job.errors.length > 0 && (
            <ul className="mt-2 max-h-24 space-y-1 overflow-y-auto text-xs text-red-200">
              {job.errors.slice(0, 5).map((err, i) => (
                <li key={i} className="truncate">
                  · {err}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}

      {/* Selection action bar */}
      {selected.size > 0 && listing && (
        <div className="mt-4 flex flex-wrap items-center gap-1.5 rounded-xl border border-brand/20 bg-brand/[0.06] px-3 py-2 animate-in fade-in-0 slide-in-from-top-1 duration-150">
          <span className="mr-1 text-sm font-medium">
            {selected.size} selected
          </span>
          <div className="mx-1 hidden h-4 w-px bg-white/10 sm:block" />
          {selectedEntries.some((e) => e.is_dir || e.kind === "plain") && (
            <Button variant="ghost" size="sm" className="hover:bg-white/8" onClick={() => void startJob("encrypt", selectedEntries)} disabled={jobRunning}>
              <Lock className="size-3.5" /> Encrypt
            </Button>
          )}
          {selectedEntries.some((e) => e.is_dir || e.kind === "encrypted") && (
            <Button variant="ghost" size="sm" className="hover:bg-white/8" onClick={() => void startJob("decrypt", selectedEntries)} disabled={jobRunning}>
              <Unlock className="size-3.5" /> Decrypt
            </Button>
          )}
          {selectedEntries.length === 1 && !selectedEntries[0].is_dir && selectedEntries[0].kind !== "incomplete" && selectedEntries[0].kind !== "symlink" && (
            <Button variant="ghost" size="sm" className="hover:bg-white/8" onClick={() => downloadEntry(selectedEntries[0])}>
              <Download className="size-3.5" /> Download
            </Button>
          )}
          {selectedEntries.length === 1 && (
            <Button
              variant="ghost"
              size="sm"
              className="hover:bg-white/8"
              onClick={() => {
                setRenameTarget(selectedEntries[0]);
                setRenameName(selectedEntries[0].name);
              }}
            >
              <Pencil className="size-3.5" /> Rename
            </Button>
          )}
          <Button
            variant="ghost"
            size="sm"
            className="text-red-200 hover:bg-red-500/15 hover:text-red-100"
            onClick={() => setDeleteTargets(selectedEntries)}
            disabled={dialogBusy}
          >
            <Trash2 className="size-3.5" /> Delete
          </Button>
          <Button variant="ghost" size="sm" className="ml-auto text-muted-foreground hover:bg-white/5" onClick={() => setSelected(new Set())}>
            <X className="size-3.5" /> Clear
          </Button>
        </div>
      )}

      {/* Content */}
      <div className="mt-4 flex-1">
        {isRootEmpty ? (
          <div className="glass flex flex-col items-center justify-center rounded-2xl px-6 py-16 text-center">
            <div className="grid size-14 place-items-center rounded-2xl bg-white/5 text-muted-foreground">
              <HardDrive className="size-7" />
            </div>
            <h2 className="mt-4 text-base font-medium">No allowed roots configured</h2>
            <p className="mt-1.5 max-w-sm text-sm leading-relaxed text-muted-foreground">
              Run <code className="rounded bg-white/5 px-1.5 py-0.5 font-mono text-xs text-foreground">amo-enc-web --setup</code> to choose the
              directories this app may access.
            </p>
          </div>
        ) : error ? (
          <div className="glass flex flex-col items-center justify-center rounded-2xl px-6 py-14 text-center">
            <div className="grid size-12 place-items-center rounded-2xl bg-destructive/12 text-red-300">
              <CircleAlert className="size-6" />
            </div>
            <h2 className="mt-4 text-base font-medium">Could not open this folder</h2>
            <p className="mt-1.5 max-w-md break-words text-sm text-muted-foreground">{error}</p>
            <div className="mt-4 flex gap-2">
              <Button variant="outline" size="sm" onClick={() => go("")}>
                Go to root
              </Button>
              <Button variant="brand" size="sm" onClick={() => void refreshListing(true)}>
                Retry
              </Button>
            </div>
          </div>
        ) : loading && !listing ? (
          view === "grid" ? (
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 md:grid-cols-4 xl:grid-cols-5">
              {Array.from({ length: 10 }).map((_, i) => (
                <Skeleton key={i} className="h-44 w-full rounded-xl" />
              ))}
            </div>
          ) : (
            <div className="space-y-2">
              {Array.from({ length: 8 }).map((_, i) => (
                <Skeleton key={i} className="h-14 w-full rounded-xl" />
              ))}
            </div>
          )
        ) : entriesEmpty ? (
          <div
            className="glass flex flex-col items-center justify-center rounded-2xl border-dashed px-6 py-16 text-center"
            onDragOver={(ev) => ev.preventDefault()}
          >
            <div className="grid size-14 place-items-center rounded-2xl bg-brand/10 text-brand">
              <FolderOpen className="size-7" />
            </div>
            <h2 className="mt-4 text-base font-medium">This folder is empty</h2>
            <p className="mt-1.5 max-w-sm text-sm leading-relaxed text-muted-foreground">
              Drop files here, upload them, or create a subfolder. Everything stays in its original directory.
            </p>
            <div className="mt-5 flex flex-wrap justify-center gap-2">
              <Button variant="brand" size="sm" onClick={() => fileInputRef.current?.click()}>
                <Upload className="size-4" /> Upload files
              </Button>
              <Button variant="outline" size="sm" className="border-white/10" onClick={() => { setNewFolderName(""); setNewFolderOpen(true); }}>
                <FolderPlus className="size-4" /> New folder
              </Button>
            </div>
          </div>
        ) : noMatches ? (
          <div className="glass flex flex-col items-center justify-center rounded-2xl px-6 py-14 text-center">
            <div className="grid size-12 place-items-center rounded-2xl bg-white/5 text-muted-foreground">
              <Search className="size-6" />
            </div>
            <h2 className="mt-4 text-base font-medium">No matching files</h2>
            <p className="mt-1.5 text-sm text-muted-foreground">Try a different search term or filter.</p>
            {hasActiveFilters && (
              <Button
                variant="outline"
                size="sm"
                className="mt-4 border-white/10"
                onClick={() => {
                  setQuery("");
                  setFilter("all");
                }}
              >
                Clear filters
              </Button>
            )}
          </div>
        ) : view === "grid" ? (
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 md:grid-cols-4 xl:grid-cols-5">
            {visible.map((e, idx) => {
              const isSel = selected.has(e.rel);
              return (
                <ContextMenu key={e.rel}>
                  <ContextMenuTrigger asChild onContextMenu={() => onContextMenuFor(e, idx)}>
                    <div
                      onClick={(ev) => handleItemClick(ev, e, idx)}
                      onDoubleClick={(ev) => {
                        ev.stopPropagation();
                        if (!e.is_dir) openEntry(e);
                      }}
                      className={cn(
                        "group relative flex cursor-default flex-col overflow-hidden rounded-xl border bg-white/[0.02] outline-none transition-all duration-150 select-none",
                        isSel
                          ? "border-brand/60 bg-brand/[0.07] shadow-[0_0_0_1px_oklch(0.78_0.14_160_/_0.25),0_10px_30px_-12px_oklch(0.78_0.14_160_/_0.35)]"
                          : "border-white/[0.07] hover:border-white/20 hover:bg-white/[0.045]",
                      )}
                    >
                      <div className="relative flex h-28 items-center justify-center overflow-hidden bg-gradient-to-br from-white/[0.045] to-transparent">
                        {e.is_dir ? (
                          <div className="grid size-14 place-items-center rounded-2xl bg-amber-400/10 text-amber-300 transition-transform duration-200 group-hover:scale-105">
                            <Folder className="size-7" strokeWidth={1.6} />
                          </div>
                        ) : (
                          <Thumb root={activeRoot} e={e} />
                        )}
                        <CheckBox checked={isSel} onToggle={(ev) => toggleChecked(e, ev)} className="absolute left-1 top-1 z-[1]" />
                        {e.kind === "encrypted" && (
                          <span className="absolute right-2 top-2 flex items-center gap-1 rounded-md border border-brand/25 bg-black/60 px-1.5 py-0.5 text-[10px] font-semibold tracking-wide text-brand backdrop-blur">
                            <Lock className="size-3" /> AMO
                          </span>
                        )}
                        {e.kind === "incomplete" && (
                          <span className="absolute right-2 top-2 flex items-center gap-1 rounded-md border border-amber-400/25 bg-black/60 px-1.5 py-0.5 text-[10px] font-semibold tracking-wide text-amber-300 backdrop-blur">
                            <FileWarning className="size-3" /> TMP
                          </span>
                        )}
                        {e.kind === "symlink" && (
                          <span className="absolute right-2 top-2 rounded-md border border-white/15 bg-black/60 px-1.5 py-0.5 text-[10px] font-semibold tracking-wide text-muted-foreground backdrop-blur">
                            LINK
                          </span>
                        )}
                      </div>
                      <div className="flex items-start gap-1.5 border-t border-white/[0.05] px-3 py-2.5">
                        <div className="min-w-0 flex-1">
                          <div className="truncate text-[13px] font-medium" title={e.name}>
                            {e.name}
                          </div>
                          <div className="mt-0.5 flex items-center gap-1 truncate text-[11px] text-muted-foreground">
                            {e.is_dir ? "Folder" : formatBytes(e.size)}
                            <span className="opacity-50">·</span>
                            <span title={formatDate(e.modified)}>{timeAgo(e.modified)}</span>
                          </div>
                        </div>
                        <DropdownMenu>
                          <DropdownMenuTrigger asChild>
                            <button
                              type="button"
                              onClick={(ev) => ev.stopPropagation()}
                              onDoubleClick={(ev) => ev.stopPropagation()}
                              className="grid size-11 shrink-0 place-items-center rounded-lg text-muted-foreground transition-colors hover:bg-white/10 hover:text-foreground lg:size-7"
                              aria-label="More actions"
                            >
                              <MoreHorizontal className="size-4" />
                            </button>
                          </DropdownMenuTrigger>
                          {renderDropdownMenu(targetsFor(e))}
                        </DropdownMenu>
                      </div>
                    </div>
                  </ContextMenuTrigger>
                  {renderContextMenu(targetsFor(e))}
                </ContextMenu>
              );
            })}
          </div>
        ) : (
          <div className="overflow-hidden rounded-2xl border border-white/[0.07] bg-white/[0.015]">
            <div className="hidden grid-cols-[minmax(0,1fr)_130px_130px_100px_40px] items-center gap-3 border-b border-white/[0.06] px-4 py-2.5 text-[11px] font-medium uppercase tracking-wider text-muted-foreground md:grid">
              <span>Name</span>
              <span>Type</span>
              <span>Modified</span>
              <span className="text-right">Size</span>
              <span />
            </div>
            {visible.map((e, idx) => {
              const isSel = selected.has(e.rel);
              return (
                <ContextMenu key={e.rel}>
                  <ContextMenuTrigger asChild onContextMenu={() => onContextMenuFor(e, idx)}>
                    <div
                      onClick={(ev) => handleItemClick(ev, e, idx)}
                      onDoubleClick={(ev) => {
                        ev.stopPropagation();
                        if (!e.is_dir) openEntry(e);
                      }}
                      className={cn(
                        "group grid cursor-default grid-cols-[minmax(0,1fr)_auto] items-center gap-3 border-b border-white/[0.04] px-4 py-2.5 text-sm transition-colors select-none last:border-b-0 md:grid-cols-[minmax(0,1fr)_130px_130px_100px_40px]",
                        isSel ? "bg-brand/[0.09]" : "hover:bg-white/[0.03]",
                      )}
                    >
                      <div className="flex min-w-0 items-center gap-3">
                        <CheckBox checked={isSel} onToggle={(ev) => toggleChecked(e, ev)} className="-ml-1" />
                        <div className={cn("grid size-8 shrink-0 place-items-center rounded-lg", toneOf(e))}>
                          <EntryGlyph e={e} className="size-4" />
                        </div>
                        <div className="min-w-0 flex-1">
                          <div className="flex items-center gap-1.5">
                            <span className="truncate font-medium" title={e.name}>
                              {e.name}
                            </span>
                            {e.kind === "encrypted" && (
                              <span className="flex shrink-0 items-center gap-0.5 rounded bg-brand/12 px-1 py-0.5 text-[10px] font-semibold text-brand">
                                <Lock className="size-2.5" /> AMO
                              </span>
                            )}
                            {e.kind === "incomplete" && (
                              <span className="shrink-0 rounded bg-amber-400/12 px-1 py-0.5 text-[10px] font-semibold text-amber-300">INCOMPLETE</span>
                            )}
                            {e.kind === "symlink" && (
                              <span className="shrink-0 rounded bg-white/8 px-1 py-0.5 text-[10px] font-semibold text-muted-foreground">SYMLINK</span>
                            )}
                          </div>
                          <div className="mt-0.5 flex items-center gap-1 text-[11px] text-muted-foreground md:hidden">
                            {e.is_dir ? "Folder" : `${formatBytes(e.size)} · ${timeAgo(e.modified)}`}
                          </div>
                          {e.kind === "encrypted" && e.original_name && (
                            <div className="hidden truncate text-[11px] text-muted-foreground md:block">Original: {e.original_name}</div>
                          )}
                        </div>
                      </div>
                      <span className="hidden truncate text-xs text-muted-foreground md:block">{typeLabel(e)}</span>
                      <span className="hidden truncate text-xs text-muted-foreground md:block" title={formatDate(e.modified)}>
                        {timeAgo(e.modified)}
                      </span>
                      <span className="hidden text-right text-xs tabular-nums text-muted-foreground md:block">{e.is_dir ? "—" : formatBytes(e.size)}</span>
                      <div className="flex justify-end md:justify-center">
                        <DropdownMenu>
                          <DropdownMenuTrigger asChild>
                            <button
                              type="button"
                              onClick={(ev) => ev.stopPropagation()}
                              onDoubleClick={(ev) => ev.stopPropagation()}
                              className="grid size-11 shrink-0 place-items-center rounded-lg text-muted-foreground transition-colors hover:bg-white/10 hover:text-foreground lg:size-7"
                              aria-label="More actions"
                            >
                              <MoreHorizontal className="size-4" />
                            </button>
                          </DropdownMenuTrigger>
                          {renderDropdownMenu(targetsFor(e))}
                        </DropdownMenu>
                      </div>
                    </div>
                  </ContextMenuTrigger>
                  {renderContextMenu(targetsFor(e))}
                </ContextMenu>
              );
            })}
          </div>
        )}
      </div>

      {/* Upload progress panel */}
      {uploads.length > 0 && (
        <div className="fixed bottom-[max(1rem,env(safe-area-inset-bottom))] right-4 z-40 w-[min(22rem,calc(100vw-2rem))] overflow-hidden rounded-2xl border border-white/10 bg-[oklch(0.17_0.01_165)]/95 shadow-2xl backdrop-blur-xl animate-in fade-in-0 slide-in-from-bottom-2 duration-200">
          <div className="flex items-center gap-2 border-b border-white/[0.06] px-3.5 py-2.5">
            <Upload className="size-4 text-brand" />
            <span className="text-sm font-medium">{uploadBusy ? "Uploading…" : "Uploads"}</span>
            <span className="ml-auto text-xs text-muted-foreground">
              {uploads.filter((u) => u.status === "done").length}/{uploads.length}
            </span>
            {!uploadBusy && (
              <button
                type="button"
                onClick={() => setUploads((prev) => prev.filter((u) => u.status === "error"))}
                className="-my-2 grid size-11 place-items-center rounded-lg text-muted-foreground hover:bg-white/5 hover:text-foreground"
                aria-label="Dismiss finished uploads"
              >
                <X className="size-3.5" />
              </button>
            )}
          </div>
          <div className="max-h-56 space-y-2.5 overflow-y-auto p-3.5">
            {uploads.map((u) => (
              <div key={u.id}>
                <div className="flex items-center gap-2 text-xs">
                  {u.status === "uploading" && <Loader2 className="size-3.5 shrink-0 animate-spin text-brand" />}
                  {u.status === "done" && <Check className="size-3.5 shrink-0 text-brand" />}
                  {u.status === "error" && <CircleAlert className="size-3.5 shrink-0 text-red-300" />}
                  <span className="min-w-0 flex-1 truncate">{u.name}</span>
                  <span className="shrink-0 tabular-nums text-muted-foreground">
                    {u.status === "error" ? "failed" : `${Math.round((u.loaded / Math.max(u.size, 1)) * 100)}%`}
                  </span>
                </div>
                {u.status === "error" ? (
                  <div className="mt-1 truncate text-[11px] text-red-300" title={u.error}>
                    {u.error}
                  </div>
                ) : (
                  <Progress value={u.size > 0 ? (u.loaded / u.size) * 100 : 100} className="mt-1.5 h-1.5 bg-white/6" />
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      {/* New folder dialog */}
      <Dialog open={newFolderOpen} onOpenChange={(o) => { if (!dialogBusy) setNewFolderOpen(o); }}>
        <DialogContent className="border-white/10 bg-[oklch(0.17_0.01_165)] sm:max-w-md">
          <form
            onSubmit={(ev) => {
              ev.preventDefault();
              void createFolder();
            }}
          >
            <DialogHeader>
              <DialogTitle className="flex items-center gap-2">
                <FolderPlus className="size-4.5 text-brand" /> New folder
              </DialogTitle>
              <DialogDescription>
                Created in {path ? <span className="font-mono text-foreground">/{path}</span> : "the root directory"}.
              </DialogDescription>
            </DialogHeader>
            <div className="my-5">
              <Input
                value={newFolderName}
                onChange={(ev) => setNewFolderName(ev.target.value)}
                placeholder="Folder name"
                autoFocus
                className="h-10 border-white/10 bg-black/30"
                disabled={dialogBusy}
              />
            </div>
            <DialogFooter>
              <Button type="button" variant="outline" className="border-white/10" onClick={() => setNewFolderOpen(false)} disabled={dialogBusy}>
                Cancel
              </Button>
              <Button type="submit" variant="brand" disabled={dialogBusy || !newFolderName.trim()}>
                {dialogBusy && <Loader2 className="size-4 animate-spin" />} Create folder
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Rename dialog */}
      <Dialog open={renameTarget !== null} onOpenChange={(o) => { if (!o && !dialogBusy) setRenameTarget(null); }}>
        <DialogContent className="border-white/10 bg-[oklch(0.17_0.01_165)] sm:max-w-md">
          <form
            onSubmit={(ev) => {
              ev.preventDefault();
              void doRename();
            }}
          >
            <DialogHeader>
              <DialogTitle className="flex items-center gap-2">
                <Pencil className="size-4 text-brand" /> Rename
              </DialogTitle>
              <DialogDescription className="break-all">
                Renaming <span className="font-mono text-foreground">{renameTarget?.name}</span>. Existing files are never overwritten.
              </DialogDescription>
            </DialogHeader>
            <div className="my-5">
              <Input
                value={renameName}
                onChange={(ev) => setRenameName(ev.target.value)}
                autoFocus
                className="h-10 border-white/10 bg-black/30"
                disabled={dialogBusy}
              />
            </div>
            <DialogFooter>
              <Button type="button" variant="outline" className="border-white/10" onClick={() => setRenameTarget(null)} disabled={dialogBusy}>
                Cancel
              </Button>
              <Button type="submit" variant="brand" disabled={dialogBusy || !renameName.trim()}>
                {dialogBusy && <Loader2 className="size-4 animate-spin" />} Rename
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      {/* Delete dialog */}
      <Dialog open={deleteTargets !== null} onOpenChange={(o) => { if (!o && !dialogBusy) setDeleteTargets(null); }}>
        <DialogContent className="border-white/10 bg-[oklch(0.17_0.01_165)] sm:max-w-md">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2 text-red-200">
              <Trash2 className="size-4" /> Delete {deleteTargets && deleteTargets.length > 1 ? `${deleteTargets.length} items` : "this item"}?
            </DialogTitle>
            <DialogDescription>
              {deleteTargets?.some((t) => t.is_dir)
                ? "Folders are deleted recursively, including everything inside them. This cannot be undone."
                : "This permanently removes the file from disk. This cannot be undone."}
            </DialogDescription>
          </DialogHeader>
          {deleteTargets && (
            <ul className="max-h-40 space-y-1 overflow-y-auto rounded-lg border border-white/[0.06] bg-black/25 p-2.5 text-xs">
              {deleteTargets.slice(0, 8).map((t) => (
                <li key={t.rel} className="flex items-center gap-2">
                  {t.is_dir ? <Folder className="size-3.5 shrink-0 text-amber-300" /> : <FileIcon className="size-3.5 shrink-0 text-muted-foreground" />}
                  <span className="truncate font-mono">{t.rel}</span>
                </li>
              ))}
              {deleteTargets.length > 8 && <li className="text-muted-foreground">…and {deleteTargets.length - 8} more</li>}
            </ul>
          )}
          <DialogFooter>
            <Button variant="outline" className="border-white/10" onClick={() => setDeleteTargets(null)} disabled={dialogBusy}>
              Cancel
            </Button>
            <Button variant="destructive" onClick={() => void doDelete()} disabled={dialogBusy}>
              {dialogBusy ? <Loader2 className="size-4 animate-spin" /> : <Trash2 className="size-4" />} Delete
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
