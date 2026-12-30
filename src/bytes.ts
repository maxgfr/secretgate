import { isUtf8 } from "node:buffer";

// A stream masked on its way to another program is that program's input: every
// byte that is not a secret's must reach it, an image or a Latin-1 log
// included. A byte that is not UTF-8 is read as a lone low surrogate
// (U+DC80 to U+DCFF, which no decoded text holds) and written back as it was.

const LONE = /(?<![\ud800-\udbff])[\udc80-\udcff]/;
const LONE_RUN = /(?<![\ud800-\udbff])[\udc80-\udcff]+/g;

/** Length of the UTF-8 sequence a first byte announces; 0 when none starts with it. */
const announced = (byte: number): number =>
  byte < 0x80 ? 1 : byte >= 0xc2 && byte < 0xe0 ? 2 : byte >= 0xe0 && byte < 0xf0 ? 3 : byte >= 0xf0 && byte < 0xf5 ? 4 : 0;

/** Where the sequence the last bytes leave open starts; the length when they leave none. */
function openTail(bytes: Buffer): number {
  for (let i = bytes.length - 1; i >= Math.max(0, bytes.length - 3); i--) {
    const n = announced(bytes[i]!);
    if (n > 0) return n > bytes.length - i ? i : bytes.length;
  }
  return bytes.length;
}

function decode(bytes: Buffer): string {
  if (isUtf8(bytes)) return bytes.toString("utf8");
  const out: string[] = [];
  let from = 0;
  for (let i = 0; i < bytes.length; ) {
    const n = announced(bytes[i]!);
    if (n === 1 || (n > 1 && i + n <= bytes.length && isUtf8(bytes.subarray(i, i + n)))) {
      i += n;
      continue;
    }
    out.push(bytes.toString("utf8", from, i), String.fromCharCode(0xdc00 + bytes[i]!));
    from = ++i;
  }
  out.push(bytes.toString("utf8", from));
  return out.join("");
}

/** Decodes a stream chunk by chunk; `end` gives what an unfinished sequence left. */
export function byteDecoder(): { write(chunk: Uint8Array): string; end(): string } {
  let open: Buffer = Buffer.alloc(0);
  return {
    write(chunk) {
      const bytes = open.length > 0 ? Buffer.concat([open, chunk]) : Buffer.from(chunk.buffer, chunk.byteOffset, chunk.byteLength);
      const end = openTail(bytes);
      open = Buffer.from(bytes.subarray(end));
      return decode(bytes.subarray(0, end));
    },
    end() {
      const rest = decode(open);
      open = Buffer.alloc(0);
      return rest;
    },
  };
}

/** Text from a byteDecoder as the bytes it came from. */
export function encodeBytes(text: string): string | Buffer {
  if (!LONE.test(text)) return text;
  const out: Buffer[] = [];
  let from = 0;
  for (const m of text.matchAll(LONE_RUN)) {
    out.push(Buffer.from(text.slice(from, m.index), "utf8"), Buffer.from(m[0], "latin1"));
    from = m.index + m[0].length;
  }
  out.push(Buffer.from(text.slice(from), "utf8"));
  return Buffer.concat(out);
}
