import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import * as redact from "../../src/redact.js";
import { runWrapped } from "../../src/run/run.js";
import { FAKE } from "../fixtures/fake-tokens.js";

// The rules cannot cover piped stdin in one pass: the windowed masker takes
// over, and what even it cannot cover is left out with a note, never
// forwarded as it came.
vi.mock("../../src/redact.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../../src/redact.js")>();
  return {
    ...actual,
    redactText: vi.fn((...args: Parameters<typeof actual.redactText>) => {
      if (args[2] === "run:stdin") throw new Error("scan budget exceeded");
      return actual.redactText(...args);
    }),
    redactTextWindowed: vi.fn(),
  };
});

let home: string;
let output: string;
const echo = (file: string) => [
  process.execPath,
  "-e",
  `const fs = require("node:fs"); fs.writeFileSync(process.argv[1], JSON.stringify({input: fs.readFileSync(0, "utf8")}))`,
  file,
];
const capture = (stdin: string) => ({ stdout: vi.fn(), stderr: vi.fn(), stdin: async () => stdin });

beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), "secretgate-run-"));
  output = join(home, "child.json");
  vi.stubEnv("SECRETGATE_HOME", home);
  vi.stubEnv("SECRETGATE_DISABLE", "0");
});
afterEach(() => {
  vi.unstubAllEnvs();
  vi.mocked(redact.redactTextWindowed).mockReset();
  rmSync(home, { recursive: true, force: true });
});

it("forwards the part the windows covered, masked, and a note for the rest", async () => {
  vi.mocked(redact.redactTextWindowed).mockReturnValue({ text: "token=SECRETGATE_0123456789ab\n", findings: [], replaced: [], withheld: true });
  const io = capture(`token=${FAKE.githubPat}\n${"more ".repeat(100)}`);
  expect(await runWrapped(echo(output), io)).toBe(0);
  const forwarded = JSON.parse(readFileSync(output, "utf8")).input;
  expect(forwarded).toBe("token=SECRETGATE_0123456789ab\n\n[secretgate: the rest of this input could not be scanned in time and was left out]\n");
  expect(io.stderr).toHaveBeenCalledWith("secretgate run: part of stdin could not be scanned and was left out\n");
});

it("leaves out, with a note, input it cannot mask at all", async () => {
  vi.mocked(redact.redactTextWindowed).mockImplementation(() => {
    throw new redact.RedactionUnsettledError();
  });
  const input = `token=${FAKE.githubPat}\n`;
  const io = capture(input);
  expect(await runWrapped(echo(output), io)).toBe(0);
  const forwarded = JSON.parse(readFileSync(output, "utf8")).input;
  expect(forwarded).toBe(`[secretgate: ${input.length} characters that could not be masked were left out]`);
  expect(forwarded).not.toContain(FAKE.githubPat);
});
