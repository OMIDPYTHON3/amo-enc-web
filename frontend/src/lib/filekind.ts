export type FileCategory = "video" | "audio" | "image" | "pdf" | "text" | "archive" | "other";

const VIDEO = new Set(["mp4", "mkv", "webm", "mov", "m4v", "avi", "ogv", "mpeg", "mpg", "m2ts", "3gp", "flv", "wmv"]);
const AUDIO = new Set(["mp3", "wav", "flac", "ogg", "oga", "m4a", "aac", "opus", "wma", "aiff"]);
const IMAGE = new Set(["jpg", "jpeg", "png", "gif", "webp", "bmp", "svg", "avif", "ico", "tif", "tiff"]);
const TEXT = new Set([
  "txt", "md", "markdown", "json", "log", "csv", "tsv", "xml", "yaml", "yml", "toml", "ini", "conf", "cfg",
  "rs", "ts", "tsx", "js", "jsx", "mjs", "cjs", "py", "go", "c", "h", "cpp", "hpp", "java", "kt", "rb", "php",
  "sh", "bash", "zsh", "fish", "html", "htm", "css", "scss", "sql", "env", "gitignore", "dockerfile",
]);
const ARCHIVE = new Set(["zip", "tar", "gz", "bz2", "xz", "7z", "rar", "zst"]);
const SUBTITLE = new Set(["vtt", "srt"]);

export function extOf(name: string): string {
  const clean = name.split("?")[0];
  const dot = clean.lastIndexOf(".");
  if (dot <= 0 || dot === clean.length - 1) return "";
  return clean.slice(dot + 1).toLowerCase();
}

export function categoryOf(name: string): FileCategory {
  const ext = extOf(name);
  if (VIDEO.has(ext)) return "video";
  if (AUDIO.has(ext)) return "audio";
  if (IMAGE.has(ext)) return "image";
  if (ext === "pdf") return "pdf";
  if (TEXT.has(ext)) return "text";
  if (ARCHIVE.has(ext)) return "archive";
  return "other";
}

export function isSubtitle(name: string): boolean {
  return SUBTITLE.has(extOf(name));
}

export type NameLike = { name: string; original_name?: string | null };

/** The logical filename: original name for encrypted entries, else the name. */
export function effectiveName(e: NameLike): string {
  if (e.original_name && e.original_name.length > 0) return e.original_name;
  return e.name;
}

export function categoryColor(cat: FileCategory | "folder" | "encrypted" | "incomplete" | "symlink"): string {
  switch (cat) {
    case "folder":
      return "text-amber-300 bg-amber-400/10";
    case "video":
      return "text-rose-300 bg-rose-400/10";
    case "audio":
      return "text-fuchsia-300 bg-fuchsia-400/10";
    case "image":
      return "text-sky-300 bg-sky-400/10";
    case "pdf":
      return "text-red-300 bg-red-400/10";
    case "text":
      return "text-slate-200 bg-slate-400/10";
    case "archive":
      return "text-orange-300 bg-orange-400/10";
    case "encrypted":
      return "text-brand bg-brand/10";
    case "incomplete":
      return "text-amber-300 bg-amber-400/10";
    case "symlink":
      return "text-muted-foreground bg-white/5";
    default:
      return "text-muted-foreground bg-white/5";
  }
}
