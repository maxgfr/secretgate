const START = "\x1b[200~";
const END = "\x1b[201~";

export const MAX_PASTE = 4 * 1024 * 1024;

// Keep only the longest suffix that could become a marker on the next push.
function partialMarker(text: string, marker: string): number {
  for (let n = Math.min(text.length, marker.length - 1); n > 0; n--) {
    if (text.endsWith(marker.slice(0, n))) return n;
  }
  return 0;
}

export function createPasteFilter({ redact, maxPaste = MAX_PASTE }: { redact: (text: string) => string; maxPaste?: number }) {
  let pending = "";
  let inside = false;
  let dropped = false;
  let size = 0;
  let pieces: string[] = [];

  function append(text: string): void {
    if (dropped) return;
    size += Buffer.byteLength(text, "utf8");
    if (size > maxPaste) {
      dropped = true;
      pieces = [];
    } else if (text) pieces.push(text);
  }

  function finish(): string {
    try {
      return dropped ? "\x07" : START + redact(pieces.join("")) + END;
    } catch {
      return "\x07";
    } finally {
      inside = dropped = false;
      size = 0;
      pieces = [];
    }
  }

  return {
    push(chunk: string): string {
      let data = pending + chunk;
      pending = "";
      let out = "";
      while (data.length) {
        const marker = inside ? END : START;
        const at = data.indexOf(marker);
        if (at < 0) {
          const held = partialMarker(data, marker);
          pending = data.slice(data.length - held);
          const ready = data.slice(0, data.length - held);
          if (inside) append(ready);
          else out += ready;
          break;
        }
        const ready = data.slice(0, at);
        if (inside) {
          append(ready);
          out += finish();
        } else {
          out += ready;
          inside = true;
        }
        data = data.slice(at + marker.length);
      }
      return out;
    },
    get hasHeldBytes(): boolean {
      return !inside && pending.length > 0;
    },
    release(): string {
      if (inside) return "";
      const out = pending;
      pending = "";
      return out;
    },
    flush(): string {
      const out = inside ? "\x07" : pending;
      pending = "";
      inside = dropped = false;
      size = 0;
      pieces = [];
      return out;
    },
  };
}
