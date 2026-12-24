import { useCallback, useEffect, useRef, useState } from "react";
import {
  Captions,
  Check,
  FileMusic,
  Loader2,
  Maximize,
  Minimize,
  Pause,
  Play,
  RotateCcw,
  RotateCw,
  Volume2,
  VolumeX,
} from "lucide-react";
import { toast } from "sonner";
import { mediaUrl } from "@/lib/api";
import { cn, formatDuration } from "@/lib/utils";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";

export type SubtitleRef = { rel: string; name: string };
type Cue = { start: number; end: number; text: string };
type SubtitleTrack = { id: string; label: string; cues: Cue[] };

function tsToSec(raw: string): number | null {
  const m = raw.trim().match(/^(?:(\d+):)?(\d{1,2}):(\d{2})[.,](\d{1,3})$/);
  if (!m) return null;
  const h = m[1] ? Number.parseInt(m[1], 10) : 0;
  const min = Number.parseInt(m[2], 10);
  const sec = Number.parseInt(m[3], 10);
  const ms = Number.parseInt(m[4].padEnd(3, "0"), 10);
  return h * 3600 + min * 60 + sec + ms / 1000;
}

/** Parse WebVTT or SubRip content into timed cues. */
export function parseSubtitles(raw: string): Cue[] {
  const lines = raw.replace(/\r/g, "").split("\n");
  const cues: Cue[] = [];
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    if (line.includes("-->")) {
      const [left, rightRaw] = line.split("-->");
      const right = (rightRaw ?? "").trim().split(/\s+/)[0] ?? "";
      const start = tsToSec(left);
      const end = tsToSec(right);
      if (start !== null && end !== null) {
        i += 1;
        const textLines: string[] = [];
        while (i < lines.length && lines[i].trim() !== "") {
          textLines.push(lines[i].trim());
          i += 1;
        }
        const text = textLines.join("\n").replace(/<[^>]+>/g, "");
        if (text) cues.push({ start, end, text });
        continue;
      }
    }
    i += 1;
  }
  cues.sort((a, b) => a.start - b.start);
  return cues;
}

/** Subtitle tracks loaded from sibling .vtt/.srt files or a local file. */
function useSubtitles(root: number, rel: string, siblings: SubtitleRef[]) {
  const [tracks, setTracks] = useState<SubtitleTrack[]>([]);
  const [activeId, setActiveId] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const inputRef = useRef<HTMLInputElement | null>(null);

  const activate = useCallback((id: string | null) => setActiveId(id), []);

  const loadRemote = useCallback(
    async (sub: SubtitleRef) => {
      const existing = tracks.find((t) => t.id === sub.rel);
      if (existing) {
        setActiveId(sub.rel);
        return;
      }
      setLoading(true);
      try {
        const res = await fetch(mediaUrl(root, sub.rel), { credentials: "same-origin" });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const text = await res.text();
        const cues = parseSubtitles(text);
        if (cues.length === 0) {
          toast.error(`No subtitle cues found in ${sub.name}`);
          return;
        }
        setTracks((prev) => [...prev, { id: sub.rel, label: sub.name, cues }]);
        setActiveId(sub.rel);
        toast.success(`Subtitles loaded: ${sub.name}`, { description: `${cues.length} cues` });
      } catch (e) {
        toast.error("Could not load subtitles", { description: e instanceof Error ? e.message : "Unknown error" });
      } finally {
        setLoading(false);
      }
    },
    [root, tracks],
  );

  const loadLocal = useCallback(async (file: File) => {
    setLoading(true);
    try {
      const text = await file.text();
      const cues = parseSubtitles(text);
      if (cues.length === 0) {
        toast.error(`No subtitle cues found in ${file.name}`);
        return;
      }
      const id = `local:${file.name}`;
      setTracks((prev) => [...prev.filter((t) => t.id !== id), { id, label: file.name, cues }]);
      setActiveId(id);
      toast.success(`Subtitles loaded: ${file.name}`, { description: `${cues.length} cues` });
    } catch (e) {
      toast.error("Could not read the subtitle file", { description: e instanceof Error ? e.message : "Unknown error" });
    } finally {
      setLoading(false);
    }
  }, []);

  // Drop subtitle tracks when the media file changes.
  useEffect(() => {
    setTracks([]);
    setActiveId(null);
  }, [rel]);

  const activeTrack = tracks.find((t) => t.id === activeId) ?? null;

  function cuesAt(time: number): string {
    if (!activeTrack) return "";
    const out: string[] = [];
    for (const c of activeTrack.cues) {
      if (c.start > time + 0.05) break;
      if (time >= c.start && time <= c.end) out.push(c.text);
    }
    return out.join("\n");
  }

  return { tracks, activeId, activate, loadRemote, loadLocal, loading, inputRef, cuesAt, siblings };
}

function SubtitleMenu({
  sub,
  onLocalClick,
}: {
  sub: ReturnType<typeof useSubtitles>;
  onLocalClick: () => void;
}) {
  const { tracks, activeId, activate, loadRemote, loading, siblings } = sub;
  const remaining = siblings.filter((s) => !tracks.some((t) => t.id === s.rel));
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <button
          type="button"
          onClick={(e) => e.stopPropagation()}
          className={cn(
            "grid size-11 place-items-center rounded-lg transition-colors hover:bg-white/15 lg:size-8",
            activeId ? "text-brand" : "text-white/85",
          )}
          aria-label="Subtitles"
          title="Subtitles"
        >
          {loading ? <Loader2 className="size-4 animate-spin" /> : <Captions className="size-4.5" />}
        </button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" side="top" className="w-64 border-white/10 bg-[oklch(0.17_0.01_165)]/95 backdrop-blur-xl">
        <DropdownMenuLabel>Subtitles</DropdownMenuLabel>
        <DropdownMenuItem onSelect={() => activate(null)}>
          <span className="flex-1">Off</span>
          {activeId === null && <Check className="size-4 text-brand" />}
        </DropdownMenuItem>
        {tracks.map((t) => (
          <DropdownMenuItem key={t.id} onSelect={() => activate(t.id)}>
            <span className="min-w-0 flex-1 truncate">{t.label}</span>
            {activeId === t.id && <Check className="size-4 shrink-0 text-brand" />}
          </DropdownMenuItem>
        ))}
        {remaining.length > 0 && (
          <>
            <DropdownMenuSeparator />
            <DropdownMenuLabel>In this folder</DropdownMenuLabel>
            {remaining.map((s) => (
              <DropdownMenuItem key={s.rel} onSelect={() => void loadRemote(s)}>
                <span className="min-w-0 flex-1 truncate">{s.name}</span>
              </DropdownMenuItem>
            ))}
          </>
        )}
        <DropdownMenuSeparator />
        <DropdownMenuItem onSelect={onLocalClick}>
          <span className="flex-1">Load subtitle file…</span>
        </DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

const RATES = [0.5, 0.75, 1, 1.25, 1.5, 1.75, 2];

export function VideoPlayer({ root, rel, title, subtitles }: { root: number; rel: string; title: string; subtitles: SubtitleRef[] }) {
  const videoRef = useRef<HTMLVideoElement | null>(null);
  const wrapRef = useRef<HTMLDivElement | null>(null);
  const hideTimer = useRef<number | null>(null);
  const [playing, setPlaying] = useState(false);
  const [time, setTime] = useState(0);
  const [duration, setDuration] = useState(0);
  const [volume, setVolume] = useState(1);
  const [muted, setMuted] = useState(false);
  const [rate, setRate] = useState(1);
  const [fullscreen, setFullscreen] = useState(false);
  const [controls, setControls] = useState(true);
  const [waiting, setWaiting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const sub = useSubtitles(root, rel, subtitles);

  const poke = useCallback(() => {
    setControls(true);
    if (hideTimer.current) window.clearTimeout(hideTimer.current);
    hideTimer.current = window.setTimeout(() => setControls(false), 2800);
  }, []);

  useEffect(() => {
    if (playing) poke();
    else setControls(true);
    return () => {
      if (hideTimer.current) window.clearTimeout(hideTimer.current);
    };
  }, [playing, poke]);

  useEffect(() => {
    const onFs = () => setFullscreen(document.fullscreenElement === wrapRef.current);
    document.addEventListener("fullscreenchange", onFs);
    return () => document.removeEventListener("fullscreenchange", onFs);
  }, []);

  const togglePlay = useCallback(async () => {
    const v = videoRef.current;
    if (!v) return;
    if (v.paused) {
      try {
        await v.play();
      } catch {
        // onError handles real failures
      }
    } else {
      v.pause();
    }
  }, []);

  const seekBy = useCallback((delta: number) => {
    const v = videoRef.current;
    if (!v) return;
    const dur = Number.isFinite(v.duration) ? v.duration : duration;
    v.currentTime = Math.min(Math.max(0, v.currentTime + delta), dur || 0);
  }, [duration]);

  const changeVolume = useCallback((nv: number) => {
    const v = videoRef.current;
    if (!v) return;
    const clamped = Math.min(1, Math.max(0, nv));
    v.volume = clamped;
    v.muted = clamped === 0;
    setVolume(clamped);
    setMuted(clamped === 0);
  }, []);

  const toggleMute = useCallback(() => {
    const v = videoRef.current;
    if (!v) return;
    v.muted = !v.muted;
    setMuted(v.muted);
  }, []);

  const changeRate = useCallback((r: number) => {
    const v = videoRef.current;
    if (v) v.playbackRate = r;
    setRate(r);
  }, []);

  const toggleFullscreen = useCallback(() => {
    const el = wrapRef.current;
    if (!el) return;
    if (document.fullscreenElement) {
      void document.exitFullscreen();
    } else {
      void el.requestFullscreen().catch(() => toast.error("Fullscreen is not available in this browser"));
    }
  }, []);

  useEffect(() => {
    function onKey(ev: KeyboardEvent) {
      const t = ev.target as HTMLElement | null;
      if (t && (t.tagName === "INPUT" || t.tagName === "TEXTAREA" || t.isContentEditable)) return;
      const v = videoRef.current;
      if (!v) return;
      switch (ev.key) {
        case " ":
          ev.preventDefault();
          void togglePlay();
          poke();
          break;
        case "ArrowLeft":
          ev.preventDefault();
          seekBy(-5);
          poke();
          break;
        case "ArrowRight":
          ev.preventDefault();
          seekBy(5);
          poke();
          break;
        case "ArrowUp":
          ev.preventDefault();
          changeVolume(v.volume + 0.05);
          poke();
          break;
        case "ArrowDown":
          ev.preventDefault();
          changeVolume(v.volume - 0.05);
          poke();
          break;
        case "f":
        case "F":
          ev.preventDefault();
          toggleFullscreen();
          break;
        case "m":
        case "M":
          ev.preventDefault();
          toggleMute();
          poke();
          break;
      }
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [togglePlay, seekBy, changeVolume, toggleFullscreen, toggleMute, poke]);

  const visible = controls || !playing;
  const progressPct = duration > 0 ? Math.min(100, (time / duration) * 100) : 0;
  const subtitleText = sub.cuesAt(time);

  return (
    <div
      ref={wrapRef}
      className={cn("group relative w-full overflow-hidden bg-black", !fullscreen && "rounded-2xl border border-white/10")}
      onMouseMove={poke}
      onMouseLeave={() => {
        if (playing) setControls(false);
      }}
    >
      <video
        ref={videoRef}
        src={mediaUrl(root, rel)}
        playsInline
        preload="metadata"
        title={title}
        className={cn("w-full bg-black object-contain", fullscreen ? "h-dvh" : "aspect-video max-h-[76vh]")}
        onClick={() => {
          // On touch screens a tap while the controls are hidden only reveals
          // them; a second tap pauses/plays instead of toggling blindly.
          if (playing && !controls) {
            poke();
            return;
          }
          void togglePlay();
          poke();
        }}
        onPlay={() => setPlaying(true)}
        onPause={() => setPlaying(false)}
        onTimeUpdate={(e) => setTime(e.currentTarget.currentTime)}
        onLoadedMetadata={(e) => {
          setDuration(e.currentTarget.duration || 0);
          e.currentTarget.volume = volume;
          e.currentTarget.playbackRate = rate;
        }}
        onDurationChange={(e) => setDuration(e.currentTarget.duration || 0)}
        onVolumeChange={(e) => {
          setVolume(e.currentTarget.volume);
          setMuted(e.currentTarget.muted);
        }}
        onWaiting={() => setWaiting(true)}
        onPlaying={() => {
          setWaiting(false);
          setError(null);
        }}
        onCanPlay={() => setWaiting(false)}
        onEnded={() => setPlaying(false)}
        onError={() => {
          setWaiting(false);
          setError("This video could not be played. The format or codec may not be supported by your browser.");
        }}
      />

      {/* Center play overlay */}
      {!playing && !error && (
        <div className="pointer-events-none absolute inset-0 z-[9] grid place-items-center bg-gradient-to-t from-black/40 via-transparent to-black/15 pb-20 sm:pb-4">
          <button
            type="button"
            onClick={() => void togglePlay()}
            className="pointer-events-auto grid size-14 place-items-center rounded-full border border-white/20 bg-black/55 text-white shadow-2xl backdrop-blur-md transition-transform hover:scale-105 active:scale-95 sm:size-20"
            aria-label="Play video"
          >
            <Play className="ml-1 size-7 fill-current sm:size-8" />
          </button>
        </div>
      )}

      {waiting && playing && (
        <div className="pointer-events-none absolute inset-0 z-[6] grid place-items-center">
          <span className="grid size-14 place-items-center rounded-full bg-black/50 text-white backdrop-blur">
            <Loader2 className="size-7 animate-spin" />
          </span>
        </div>
      )}

      {error && (
        <div className="absolute inset-0 z-[7] flex flex-col items-center justify-center gap-3 bg-black/80 px-6 text-center">
          <div className="grid size-12 place-items-center rounded-2xl bg-red-500/15 text-red-300">
            <Captions className="size-6" />
          </div>
          <p className="max-w-sm text-sm text-white/90">{error}</p>
          <p className="text-xs text-white/60">You can still download the file and play it with a local player.</p>
        </div>
      )}

      {/* Subtitles */}
      {subtitleText && (
        <div className="pointer-events-none absolute inset-x-0 bottom-24 z-[8] flex justify-center px-6 sm:bottom-28">
          <div className="max-w-[88%] whitespace-pre-line rounded-lg bg-black/75 px-3 py-1.5 text-center text-base font-medium leading-snug text-white shadow-lg sm:text-xl">
            {subtitleText}
          </div>
        </div>
      )}

      {/* Controls */}
      <div
        className={cn(
          "absolute inset-x-0 bottom-0 z-10 bg-gradient-to-t from-black/95 via-black/70 to-transparent px-3 pb-2 pt-6 transition-opacity duration-200 sm:px-4 sm:pb-3 sm:pt-12",
          visible ? "opacity-100" : "pointer-events-none opacity-0",
        )}
        onClick={(e) => e.stopPropagation()}
        onPointerDown={poke}
      >
        <input
          type="range"
          min={0}
          max={duration || 0}
          step={0.01}
          value={Math.min(time, duration || 0)}
          onChange={(e) => {
            const t = Number(e.target.value);
            if (videoRef.current) videoRef.current.currentTime = t;
            setTime(t);
          }}
          aria-label="Seek"
          className="h-7 w-full cursor-pointer appearance-none rounded-full border-y-[11px] border-transparent bg-clip-content [accent-color:var(--brand)] lg:h-6 lg:border-y-[9px]"
          style={{
            background: `linear-gradient(to right, var(--brand) 0%, var(--brand) ${progressPct}%, rgba(255,255,255,0.22) ${progressPct}%, rgba(255,255,255,0.22) 100%)`,
          }}
        />
        <div className="mt-2 flex items-center gap-0.5 text-white sm:gap-1.5">
          <button type="button" onClick={() => void togglePlay()} className="grid size-11 shrink-0 place-items-center rounded-lg transition-colors hover:bg-white/15 lg:size-9" aria-label={playing ? "Pause" : "Play"}>
            {playing ? <Pause className="size-5 fill-current" /> : <Play className="size-5 fill-current" />}
          </button>
          <button type="button" onClick={() => seekBy(-10)} className="hidden size-11 shrink-0 place-items-center rounded-lg transition-colors hover:bg-white/15 sm:grid lg:size-9" aria-label="Back 10 seconds" title="Back 10s (←)">
            <RotateCcw className="size-4.5" />
          </button>
          <button type="button" onClick={() => seekBy(10)} className="hidden size-11 shrink-0 place-items-center rounded-lg transition-colors hover:bg-white/15 sm:grid lg:size-9" aria-label="Forward 10 seconds" title="Forward 10s (→)">
            <RotateCw className="size-4.5" />
          </button>
          <div className="ml-1 whitespace-nowrap font-mono text-[11px] tabular-nums text-white/90 sm:text-xs">
            {formatDuration(time || 0)} <span className="text-white/45">/</span> {duration > 0 ? formatDuration(duration) : "—"}
          </div>

          <div className="ml-auto flex items-center gap-0.5 sm:gap-1">
            <div className="hidden items-center gap-1 sm:flex">
              <button type="button" onClick={toggleMute} className="grid size-11 shrink-0 place-items-center rounded-lg transition-colors hover:bg-white/15 lg:size-9" aria-label={muted ? "Unmute" : "Mute"} title="Mute (M)">
                {muted || volume === 0 ? <VolumeX className="size-4.5" /> : <Volume2 className="size-4.5" />}
              </button>
              <input
                type="range"
                min={0}
                max={1}
                step={0.05}
                value={muted ? 0 : volume}
                onChange={(e) => changeVolume(Number(e.target.value))}
                aria-label="Volume"
                className="h-11 w-16 cursor-pointer accent-[var(--brand)] lg:h-9 lg:w-20"
              />
            </div>

            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <button type="button" className="grid h-11 min-w-11 shrink-0 place-items-center rounded-lg px-2 text-xs font-semibold tabular-nums transition-colors hover:bg-white/15 lg:h-8" aria-label="Playback speed" title="Playback speed">
                  {rate}x
                </button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end" side="top" className="min-w-28 border-white/10 bg-[oklch(0.17_0.01_165)]/95 backdrop-blur-xl">
                <DropdownMenuLabel>Playback speed</DropdownMenuLabel>
                {RATES.map((r) => (
                  <DropdownMenuItem key={r} onSelect={() => changeRate(r)}>
                    <span className="flex-1 tabular-nums">{r}x</span>
                    {rate === r && <Check className="size-4 text-brand" />}
                  </DropdownMenuItem>
                ))}
              </DropdownMenuContent>
            </DropdownMenu>

            <SubtitleMenu sub={sub} onLocalClick={() => sub.inputRef.current?.click()} />

            <button type="button" onClick={toggleFullscreen} className="grid size-11 shrink-0 place-items-center rounded-lg transition-colors hover:bg-white/15 lg:size-9" aria-label={fullscreen ? "Exit fullscreen" : "Fullscreen"} title="Fullscreen (F)">
              {fullscreen ? <Minimize className="size-4.5" /> : <Maximize className="size-4.5" />}
            </button>
          </div>
        </div>
      </div>

      <input
        ref={sub.inputRef}
        type="file"
        accept=".vtt,.srt,text/vtt,application/x-subrip"
        className="hidden"
        onChange={(e) => {
          const f = e.target.files?.[0];
          e.target.value = "";
          if (f) void sub.loadLocal(f);
        }}
      />
    </div>
  );
}

export function AudioPlayer({ root, rel, title }: { root: number; rel: string; title: string }) {
  const audioRef = useRef<HTMLAudioElement | null>(null);
  const [playing, setPlaying] = useState(false);
  const [time, setTime] = useState(0);
  const [duration, setDuration] = useState(0);
  const [volume, setVolume] = useState(1);
  const [muted, setMuted] = useState(false);
  const [rate, setRate] = useState(1);
  const [waiting, setWaiting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const togglePlay = useCallback(async () => {
    const a = audioRef.current;
    if (!a) return;
    if (a.paused) {
      try {
        await a.play();
      } catch {
        // onError handles real failures
      }
    } else {
      a.pause();
    }
  }, []);

  const seekBy = useCallback(
    (delta: number) => {
      const a = audioRef.current;
      if (!a) return;
      const dur = Number.isFinite(a.duration) ? a.duration : duration;
      a.currentTime = Math.min(Math.max(0, a.currentTime + delta), dur || 0);
    },
    [duration],
  );

  const changeVolume = useCallback((nv: number) => {
    const a = audioRef.current;
    if (!a) return;
    const clamped = Math.min(1, Math.max(0, nv));
    a.volume = clamped;
    a.muted = clamped === 0;
    setVolume(clamped);
    setMuted(clamped === 0);
  }, []);

  const changeRate = useCallback((r: number) => {
    const a = audioRef.current;
    if (a) a.playbackRate = r;
    setRate(r);
  }, []);

  useEffect(() => {
    function onKey(ev: KeyboardEvent) {
      const t = ev.target as HTMLElement | null;
      if (t && (t.tagName === "INPUT" || t.tagName === "TEXTAREA" || t.isContentEditable)) return;
      switch (ev.key) {
        case " ":
          ev.preventDefault();
          void togglePlay();
          break;
        case "ArrowLeft":
          ev.preventDefault();
          seekBy(-5);
          break;
        case "ArrowRight":
          ev.preventDefault();
          seekBy(5);
          break;
      }
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [togglePlay, seekBy]);

  const progressPct = duration > 0 ? Math.min(100, (time / duration) * 100) : 0;

  return (
    <div className="relative overflow-hidden rounded-2xl border border-white/10 bg-gradient-to-br from-fuchsia-500/10 via-white/[0.02] to-sky-500/10 p-5 sm:p-10">
      <div className="pointer-events-none absolute -top-24 left-1/2 h-56 w-56 -translate-x-1/2 rounded-full bg-fuchsia-500/20 blur-3xl" />
      <audio
        ref={audioRef}
        src={mediaUrl(root, rel)}
        preload="metadata"
        onPlay={() => setPlaying(true)}
        onPause={() => setPlaying(false)}
        onTimeUpdate={(e) => setTime(e.currentTarget.currentTime)}
        onLoadedMetadata={(e) => {
          setDuration(e.currentTarget.duration || 0);
          e.currentTarget.volume = volume;
          e.currentTarget.playbackRate = rate;
        }}
        onDurationChange={(e) => setDuration(e.currentTarget.duration || 0)}
        onVolumeChange={(e) => {
          setVolume(e.currentTarget.volume);
          setMuted(e.currentTarget.muted);
        }}
        onWaiting={() => setWaiting(true)}
        onPlaying={() => {
          setWaiting(false);
          setError(null);
        }}
        onCanPlay={() => setWaiting(false)}
        onEnded={() => setPlaying(false)}
        onError={() => {
          setWaiting(false);
          setError("This audio file could not be played. The format may not be supported by your browser.");
        }}
      />
      <div className="relative flex flex-col items-center">
        <div className="relative grid size-36 place-items-center rounded-3xl border border-white/10 bg-gradient-to-br from-fuchsia-500/25 to-sky-500/20 shadow-2xl sm:size-44">
          <FileMusic className="size-16 text-fuchsia-200/90" strokeWidth={1.3} />
        </div>
        <h2 className="mt-6 max-w-full break-words text-center text-base font-medium sm:text-lg" title={title}>
          {title}
        </h2>
        {error ? (
          <p className="mt-3 max-w-sm text-center text-sm text-red-200">{error}</p>
        ) : (
          <p className="mt-1 text-xs text-muted-foreground">{waiting || playing ? "Streaming and decrypting in memory" : "Ready to play"}</p>
        )}

        <div className="mt-8 w-full max-w-xl">
          <input
            type="range"
            min={0}
            max={duration || 0}
            step={0.01}
            value={Math.min(time, duration || 0)}
            onChange={(e) => {
              const t = Number(e.target.value);
              if (audioRef.current) audioRef.current.currentTime = t;
              setTime(t);
            }}
            aria-label="Seek"
            className="h-11 w-full cursor-pointer rounded-full bg-clip-content py-[18px] [accent-color:var(--brand)]"
            style={{
              background: `linear-gradient(to right, var(--brand) 0%, var(--brand) ${progressPct}%, rgba(255,255,255,0.16) ${progressPct}%, rgba(255,255,255,0.16) 100%)`,
            }}
          />
          <div className="mt-1.5 flex justify-between font-mono text-[11px] tabular-nums text-muted-foreground">
            <span>{formatDuration(time || 0)}</span>
            <span>{duration > 0 ? formatDuration(duration) : "—"}</span>
          </div>
        </div>

        <div className="mt-4 flex flex-wrap items-center justify-center gap-3">
          <button
            type="button"
            onClick={() => seekBy(-10)}
            className="grid size-11 place-items-center rounded-full border border-white/10 bg-white/[0.04] text-foreground transition-colors hover:bg-white/10"
            aria-label="Back 10 seconds"
          >
            <RotateCcw className="size-5" />
          </button>
          <button
            type="button"
            onClick={() => void togglePlay()}
            className="grid size-16 place-items-center rounded-full bg-brand text-brand-foreground shadow-glow transition-transform hover:scale-105 active:scale-95"
            aria-label={playing ? "Pause" : "Play"}
          >
            {waiting && playing ? <Loader2 className="size-7 animate-spin" /> : playing ? <Pause className="size-7 fill-current" /> : <Play className="ml-0.5 size-7 fill-current" />}
          </button>
          <button
            type="button"
            onClick={() => seekBy(10)}
            className="grid size-11 place-items-center rounded-full border border-white/10 bg-white/[0.04] text-foreground transition-colors hover:bg-white/10"
            aria-label="Forward 10 seconds"
          >
            <RotateCw className="size-5" />
          </button>
        </div>

        <div className="mt-7 flex w-full max-w-xl flex-wrap items-center justify-center gap-4 sm:justify-between">
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => {
                const a = audioRef.current;
                if (a) {
                  a.muted = !a.muted;
                  setMuted(a.muted);
                }
              }}
              className="grid size-11 shrink-0 place-items-center rounded-lg text-muted-foreground transition-colors hover:bg-white/5 hover:text-foreground lg:size-8"
              aria-label={muted ? "Unmute" : "Mute"}
            >
              {muted || volume === 0 ? <VolumeX className="size-4.5" /> : <Volume2 className="size-4.5" />}
            </button>
            <input
              type="range"
              min={0}
              max={1}
              step={0.05}
              value={muted ? 0 : volume}
              onChange={(e) => changeVolume(Number(e.target.value))}
              aria-label="Volume"
              className="h-11 w-24 cursor-pointer accent-[var(--brand)] sm:w-28 lg:h-9"
            />
          </div>
          <div className="flex flex-wrap items-center justify-center gap-1">
            <span className="mr-1 text-[11px] uppercase tracking-wider text-muted-foreground">Speed</span>
            {RATES.map((r) => (
              <button
                key={r}
                type="button"
                onClick={() => changeRate(r)}
                className={cn(
                  "min-h-11 min-w-11 rounded-lg px-2 py-2 text-xs tabular-nums transition-colors lg:min-h-8 lg:min-w-0 lg:rounded-md lg:py-1",
                  rate === r ? "bg-brand/15 font-semibold text-brand" : "text-muted-foreground hover:bg-white/5 hover:text-foreground",
                )}
              >
                {r}x
              </button>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
