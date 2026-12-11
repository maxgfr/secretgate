// Input past one window (a long paste, piped stdin) is masked a window at a
// time and forwarded as it goes, never dropped. A window ends where a secret
// cannot be cut in two: on a line break when there is one in its second half,
// else after its last space, else after its last character no token holds
// (minified JSON has quotes and commas), and never inside a PEM block that
// opens before it.

/** Characters masked at once. */
export const MASK_WINDOW = 4 * 1024 * 1024;

// Characters a token (a key, a base64 or URL-safe value) is made of.
const TOKEN_CHAR = /[A-Za-z0-9+/=_.~%-]/;

function lastIndexWhere(text: string, before: number, test: (c: string) => boolean): number {
  for (let i = before - 1; i >= 0; i--) if (test(text[i]!)) return i;
  return -1;
}

/** Where the window over `text` (longer than `size`) ends: an offset in (0, size]. */
export function windowCut(text: string, size: number): number {
  let cut = size;
  const nl = text.lastIndexOf("\n", size - 1);
  if (nl >= size / 2) cut = nl + 1;
  else {
    const space = lastIndexWhere(text, size, (c) => c === " " || c === "\t" || c === "\n" || c === "\r");
    const other = space >= 0 ? space : lastIndexWhere(text, size, (c) => !TOKEN_CHAR.test(c));
    if (other >= 0) cut = other + 1;
  }
  const c = text.charCodeAt(cut - 1);
  if (cut > 1 && c >= 0xd800 && c <= 0xdbff) cut--;
  // A PEM block open at the cut moves it back to the start of the block's line.
  const begin = text.lastIndexOf("-----BEGIN ", cut - 1);
  if (begin >= 0) {
    const end = text.indexOf("-----END ", begin);
    const close = end < 0 ? -1 : text.indexOf("-----", end + 9);
    if (close < 0 || close + 5 > cut) {
      const line = text.lastIndexOf("\n", begin - 1) + 1;
      if (line > 0) cut = line;
    }
  }
  return cut;
}

/** Feed text in, get it back masked, one window at a time; `end` masks the rest. */
export function createWindowMasker(mask: (text: string) => string, size = MASK_WINDOW) {
  let carry = "";
  return {
    push(text: string): string {
      carry += text;
      let out = "";
      while (carry.length > size) {
        const cut = windowCut(carry, size);
        out += mask(carry.slice(0, cut));
        carry = carry.slice(cut);
      }
      return out;
    },
    end(): string {
      const rest = carry;
      carry = "";
      return rest ? mask(rest) : "";
    },
    /** Characters held for the next window. */
    get held(): number {
      return carry.length;
    },
  };
}
