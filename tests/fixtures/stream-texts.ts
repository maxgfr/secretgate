// Random outputs with secrets planted in them, and random ways to print them,
// for the property the streaming masker holds: a pause hides nothing less
// than the same output in one go. Each secret comes first with what tells it
// is one (its name, its own shape), then alone. Everything is made up.

export type StreamMode = "rules" | "sensitive";
/** What the masker is told once a piece is in: nothing, a short pause, a long one, one longer than anything is held for. */
export type Pause = "none" | "short" | "long" | "over";

export interface StreamCase {
  text: string;
  secrets: string[];
  ordinary: string[];
  steps: Array<{ piece: string; pause: Pause }>;
}

const LOWER = "abcdefghijkmnpqrstuvwxyz";
const ALNUM = `${LOWER}ABCDEFGHJKLMNPQRSTUVWXYZ23456789`;
const ORDINARY = [
  "Compiling module 12 of 40",
  "GET /api/users 200 12ms",
  '  "name": "web-app",',
  "10:22:31 INFO ready on http://localhost:3000",
  "const passed = results.length;",
  "- item one",
  "Waiting for the server",
  "",
];

function dice(seed: number) {
  let state = (seed * 2654435761) >>> 0;
  const below = (n: number): number => {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    return Math.floor((state / 2 ** 32) * n);
  };
  const pick = <T>(list: readonly T[]): T => list[below(list.length)]!;
  const word = (from: string, n: number): string => Array.from({ length: n }, () => from[below(from.length)]).join("");
  return { below, pick, word };
}

export function streamCase(seed: number, mode: StreamMode): StreamCase {
  const { below, pick, word } = dice(seed);
  const secrets: string[] = [];
  const ordinary: string[] = [];
  const planted = (secret: string): string => {
    secrets.push(secret);
    return secret;
  };
  // Two words, a digit and symbols: no rule knows it by its shape.
  const password = () => planted(`${word(LOWER, 4).replace(/^./, (c) => c.toUpperCase())}!${2 + below(8)}#${word(ALNUM, 4 + below(8))}`);
  const token = () => planted(`gh${"p_"}${word(ALNUM, 36)}`);
  const random = () => planted(word(ALNUM, 20 + below(12)));
  const encoded = () => planted(Buffer.from(`${word(LOWER, 4)}${below(10)}`).toString("base64"));

  const named: Array<() => string> = [
    () => `password="${password()}"`,
    () => `export DB_PASSWORD='${password()}'`,
    () => `{"client_secret": "${random()}", "id": ${below(100)}}`,
    () => `api_key: ${random()}`,
    () => `postgres://app:${random()}@db.internal:5432/app`,
    () => `token ${token()} accepted`,
    () => `Authorization: Bearer ${random()}`,
    () => `password=${password()}`,
    () => `db_password="${secrets.length > 0 ? planted(`${pick(secrets)}-${word(ALNUM, 6 + below(6))}`) : password()}"`,
    () => `api_key:\n${random()}`,
    () => `-----BEGIN ${"PRIVATE KEY-----"}\n${planted(word(ALNUM, 64))}\n${planted(word(ALNUM, 64))}\n-----END ${"PRIVATE KEY-----"}`,
  ];
  const ofFile: Array<() => string> = [
    () => `PASSWORD=${encoded()}`,
    () => `SERVICE_CODE=${password()}`,
    () => `MULTI="${password()}\n${password()}"`,
    () => `block: |\n  ${password()}\n  ${random()}\nnext: ${password()}`,
    () => `  "kept": "${password()}",`,
    () => `# the old password ${password()}`,
    () => random(),
    () => `machine db.internal login app password ${password()}`,
  ];

  const lines: string[] = [];
  for (let n = 3 + below(8); n > 0; n--) {
    const kind = below(10);
    if (kind < 4 && mode === "rules") {
      const line = pick(ORDINARY);
      ordinary.push(line);
      lines.push(line);
    } else if (kind < 7 && mode === "rules" && secrets.length > 0) {
      lines.push(pick([(s: string) => `retry ${s}`, (s: string) => `echo ${s}; done`, (s: string) => `(${s})`])(pick(secrets)));
    } else lines.push(pick(mode === "sensitive" && below(4) > 0 ? ofFile : named)());
  }
  const text = `${lines.join("\n")}${below(2) ? "\n" : ""}`;

  // Cut anywhere, more often in or next to a secret.
  const cuts = new Set<number>();
  for (let n = below(10); n > 0; n--) {
    const secret = pick(secrets.length > 0 && below(3) > 0 ? secrets : [""]);
    const at = secret ? text.indexOf(secret) + below(secret.length + 4) - 2 : below(text.length);
    if (at > 0 && at < text.length) cuts.add(at);
  }
  const steps: StreamCase["steps"] = [];
  let from = 0;
  for (const cut of [...cuts].sort((a, b) => a - b)) {
    steps.push({ piece: text.slice(from, cut), pause: pick(["none", "short", "long", "long", "over"] as const) });
    from = cut;
  }
  steps.push({ piece: text.slice(from), pause: "none" });
  return { text, secrets, ordinary, steps };
}
