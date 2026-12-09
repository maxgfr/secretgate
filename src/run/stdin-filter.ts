// Keep complete lines together, and private-key blocks together across lines.
// Oversized records are discarded through their boundary, not split into
// fragments that the scanner could no longer recognize.
const CAP = 1024 * 1024;
const BEGIN = /-----BEGIN [^\r\n]*PRIVATE KEY-----/;
const END = /-----END [^\r\n]*PRIVATE KEY-----/;

export function createStdinFilter(redact: (text: string) => string, notice: () => void, cap = CAP) {
  let line = "";
  let block = "";
  let key = false;
  let dropped = false;
  let longLine = false;
  const scan = (text: string): string => {
    try {
      return redact(text);
    } catch {
      notice();
      return "";
    }
  };
  const complete = (text: string) => {
    if (!key && BEGIN.test(text)) key = true;
    if (key) {
      if (!dropped) block += text;
      if (Buffer.byteLength(block) > cap) {
        notice();
        dropped = true;
        block = "";
      }
      if (!END.test(text)) return "";
      const out = dropped ? "" : scan(block);
      block = "";
      key = dropped = false;
      return out;
    }
    return scan(text);
  };
  return {
    push(chunk: string): string {
      let out = "";
      for (const part of chunk.match(/[^\n]*\n|[^\n]+/g) ?? []) {
        if (!longLine) line += part;
        if (Buffer.byteLength(line) > cap) {
          if (key || BEGIN.test(line)) key = dropped = true;
          block = line = "";
          longLine = true;
          notice();
        }
        if (part.endsWith("\n")) {
          if (!longLine) out += complete(line);
          line = "";
          longLine = false;
        }
      }
      return out;
    },
    flush(): string {
      const out = longLine ? "" : complete(line);
      // An incomplete private-key block cannot safely be scanned as a key.
      if (key && !dropped) notice();
      return out;
    },
  };
}
