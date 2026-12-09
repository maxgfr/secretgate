const START = "\x1b[200~";
const END = "\x1b[201~";

export const MAX_PASTE = 4 * 1024 * 1024;
export const PASTE_IDLE_MS = 3000;

// Keep only the longest suffix that could become a marker on the next push.
function partialMarker(text: string, marker: string): number {
  for (let n = Math.min(text.length, marker.length - 1); n > 0; n--) {
    if (text.endsWith(marker.slice(0, n))) return n;
  }
  return 0;
}

export function createPasteFilter({ redact, maxPaste = MAX_PASTE }: { redact: (text: string) => string; maxPaste?: number }) {
  let pending = "";
  let mode: "normal" | "paste" | "discard" = "normal";
  let size = 0;
  let pieces: string[] = [];
  let userEnter = false;
  let depth = 0;

  function drop(): string {
    mode = "discard";
    pieces = [];
    size = 0;
    return "\x07";
  }

  function append(text: string): string {
    if (mode === "discard") {
      // A stream without an END cannot be distinguished from more keyboard
      // input. Permit interrupt, but never forward the discarded payload.
      return text.includes("\x03") ? "\x03" : "";
    }
    size += Buffer.byteLength(text, "utf8");
    if (size > maxPaste) return drop();
    if (text) pieces.push(text);
    return "";
  }

  function reset(): void {
    mode = "normal";
    depth = 0;
    size = 0;
    pieces = [];
  }

  function finish(): string {
    try {
      return mode === "discard" ? "" : START + redact(pieces.join("")) + END;
    } catch {
      return "\x07";
    } finally {
      reset();
    }
  }

  return {
    push(chunk: string): string {
      userEnter = false;
      let data = pending + chunk;
      pending = "";
      let out = "";
      while (data.length) {
        const markers = mode === "normal" ? [START] : [START, END];
        const hits = markers
          .map((marker) => ({ marker, at: data.indexOf(marker) }))
          .filter((h) => h.at >= 0)
          .sort((a, b) => a.at - b.at);
        const hit = hits[0];
        const held = hit ? 0 : Math.max(...markers.map((marker) => partialMarker(data, marker)));
        const ready = data.slice(0, hit?.at ?? data.length - held);
        if (mode === "normal") {
          out += ready;
          if (ready) userEnter = ready.endsWith("\r");
        } else out += append(ready);
        if (!hit) {
          pending = data.slice(data.length - held);
          break;
        }
        if (hit.marker === END) {
          if (--depth === 0) out += finish();
        } else if (mode === "normal") {
          mode = "paste";
          depth = 1;
          userEnter = false;
        } else {
          depth++;
          if (mode === "paste") out += drop();
        }
        data = data.slice(hit.at + hit.marker.length);
      }
      return out;
    },
    get userEnter(): boolean {
      return userEnter && mode === "normal" && !pending;
    },
    get inPaste(): boolean {
      return mode === "paste";
    },
    get releaseDelay(): number | undefined {
      if (mode !== "normal") return undefined;
      return pending === "\x1b" ? 15 : pending === "\x1b[" ? 100 : undefined;
    },
    get hasHeldBytes(): boolean {
      return mode === "normal" && pending.length > 0;
    },
    release(): string {
      if (mode !== "normal" || (pending !== "\x1b" && pending !== "\x1b[")) return "";
      const out = pending;
      pending = "";
      return out;
    },
    expire(): string {
      return mode === "paste" ? drop() : "";
    },
    flush(): string {
      const out = mode === "paste" ? "\x07" : mode === "normal" ? pending : "";
      pending = "";
      reset();
      return out;
    },
  };
}
