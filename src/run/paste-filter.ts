import { MASK_WINDOW, windowCut } from "./windows.js";

const START = "\x1b[200~";
const END = "\x1b[201~";

export const PASTE_IDLE_MS = 3000;

// Keep only the longest suffix that could become a marker on the next push.
function partialMarker(text: string, marker: string): number {
  for (let n = Math.min(text.length, marker.length - 1); n > 0; n--) {
    if (text.endsWith(marker.slice(0, n))) return n;
  }
  return 0;
}

/**
 * A paste is masked before the agent sees it. One that fits in a window goes
 * out whole once it ends; a longer one goes out a masked window at a time
 * (`window` characters), inside the one bracketed paste. A window the masker
 * fails on is left out, with a bell: never forwarded as it came.
 */
export function createPasteFilter({ redact, window = MASK_WINDOW }: { redact: (text: string) => string; window?: number }) {
  let pending = "";
  let mode: "normal" | "paste" | "discard" = "normal";
  let buffer = "";
  let opened = false;
  let failed = false;
  let userEnter = false;
  let depth = 0;
  let released = "";
  let releasedStart = 0;

  // The opening marker goes out with the first window, once.
  function open(): string {
    if (opened) return "";
    opened = true;
    return START.slice(releasedStart);
  }

  function mask(text: string): string {
    try {
      return redact(text);
    } catch {
      failed = true;
      return "";
    }
  }

  // A paste already partly forwarded is closed, so the agent leaves paste mode.
  function drop(): string {
    const out = (opened ? END : "") + "\x07";
    mode = "discard";
    buffer = "";
    opened = false;
    return out;
  }

  function append(text: string): string {
    if (mode === "discard") return "";
    buffer += text;
    let out = "";
    while (buffer.length > window) {
      const cut = windowCut(buffer, window);
      const masked = mask(buffer.slice(0, cut));
      out += open() + masked;
      buffer = buffer.slice(cut);
    }
    return out;
  }

  function reset(): void {
    mode = "normal";
    depth = 0;
    releasedStart = 0;
    buffer = "";
    opened = false;
    failed = false;
  }

  function finish(): string {
    try {
      if (mode === "discard") return "";
      // The one-off bypass holds for a paste that fits in one window: a longer one is already partly masked.
      const body = !opened && buffer.includes("[allow-secret]") ? buffer : mask(buffer);
      if (failed && !opened) return "\x07";
      return open() + body + END + (failed ? "\x07" : "");
    } finally {
      reset();
    }
  }

  return {
    push(chunk: string): string {
      userEnter = false;
      let data = pending + chunk;
      if (released) {
        // Only the very next chunk may complete a released prefix. Holding
        // further partial matches would swallow ordinary typing after Escape.
        const combined = released + chunk;
        if (combined.startsWith(START)) {
          releasedStart = released.length;
          mode = "paste";
          depth = 1;
          data = combined.slice(START.length);
        }
      }
      released = "";
      pending = "";
      let out = "";
      while (data.length) {
        if (mode === "discard" && data.includes("\x03")) {
          const interrupt = data.indexOf("\x03");
          const end = data.indexOf(END);
          if (end < 0 || interrupt < end) {
            reset();
            out += "\x03";
            data = data.slice(interrupt + 1);
            continue;
          }
        }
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
    get discarding(): boolean {
      return mode === "discard";
    },
    get inPaste(): boolean {
      return mode === "paste";
    },
    get releaseDelay(): number | undefined {
      if (mode !== "normal") return undefined;
      if (released) return undefined;
      return pending === "\x1b" ? 15 : pending === "\x1b[" ? 100 : undefined;
    },
    get hasHeldBytes(): boolean {
      return mode === "normal" && pending.length > 0;
    },
    release(): string {
      if (mode !== "normal") return "";
      if (released) return "";
      if (pending !== "\x1b" && pending !== "\x1b[") return "";
      const out = pending;
      pending = "";
      released = out;
      return out;
    },
    expire(): string {
      return mode === "paste" ? drop() : "";
    },
    flush(): string {
      const out = mode === "paste" ? (opened ? END : "") + "\x07" : mode === "normal" ? pending : "";
      pending = "";
      reset();
      released = "";
      return out;
    },
  };
}
