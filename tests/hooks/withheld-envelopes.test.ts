import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { handleClaudeCode } from "../../src/hooks/claude-code.js";

// A withheld output keeps the shape of the tool's own: Claude Code 2.1.345
// drops a PostToolUse replacement "that does not match the tool's output
// shape" and uses the original — which would let out-of-scope content through.

let home: string;
let proj: string;
beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), "secretgate-envelopes-"));
  process.env.SECRETGATE_HOME = home;
  proj = mkdtempSync(join(tmpdir(), "secretgate-envelopes-proj-"));
  mkdirSync(join(proj, ".git"));
  mkdirSync(join(proj, "docs"));
  writeFileSync(join(proj, "docs", "private.md"), "private notes");
  writeFileSync(join(proj, "docs", "nb.ipynb"), "{}");
  writeFileSync(join(proj, "docs", "pic.png"), "x");
  writeFileSync(join(proj, ".secretgate.json"), JSON.stringify({ scope: { deny: ["docs/**"], temp: false } }));
});
afterEach(() => {
  delete process.env.SECRETGATE_HOME;
  rmSync(home, { recursive: true, force: true });
  rmSync(proj, { recursive: true, force: true });
});

let n = 0;
async function withheld(tool_name: string, tool_input: Record<string, unknown>, tool_response: unknown): Promise<any> {
  const id = `toolu_${n++}`;
  const base = { session_id: "env", cwd: proj, tool_name, tool_input, tool_use_id: id };
  await handleClaudeCode("pre-tool-use", JSON.stringify({ ...base, hook_event_name: "PreToolUse" }));
  const r = await handleClaudeCode("post-tool-use", JSON.stringify({ ...base, hook_event_name: "PostToolUse", tool_response }));
  expect(r.stdout).not.toContain("private notes");
  expect(r.stdout).not.toContain("iVBORw0KGgo");
  return JSON.parse(r.stdout).hookSpecificOutput.updatedToolOutput;
}

const NOTICE = /^\[secretgate withheld this tool output: /;

describe("withheld envelopes keep each built-in tool's output shape", () => {
  it.each(["content", "files_with_matches", "count"])("Grep (%s mode)", async (mode) => {
    const out = await withheld(
      "Grep",
      { pattern: "notes", path: "docs", output_mode: mode },
      { mode, numFiles: 1, filenames: [join(proj, "docs", "private.md")], content: "docs/private.md:private notes", numLines: 1 },
    );
    expect(["content", "files_with_matches", "count"]).toContain(out.mode);
    expect(out.mode).toBe("content");
    expect(out.content).toMatch(NOTICE);
    expect(out.filenames).toEqual([]);
    expect(typeof out.numFiles).toBe("number");
    expect(typeof out.numLines).toBe("number");
  });

  it("Glob", async () => {
    const out = await withheld(
      "Glob",
      { pattern: "*", path: "docs" },
      { filenames: [join(proj, "docs", "private.md")], numFiles: 1, truncated: false, durationMs: 3 },
    );
    expect(out.filenames).toHaveLength(1);
    expect(out.filenames[0]).toMatch(NOTICE);
    expect(out.truncated).toBe(false);
    expect(out.durationMs).toBe(3);
  });

  it("Read of a text file", async () => {
    const filePath = join(proj, "docs", "private.md");
    const out = await withheld(
      "Read",
      { file_path: filePath },
      { type: "text", file: { filePath, content: "private notes", numLines: 1, startLine: 1, totalLines: 1 } },
    );
    expect(out.type).toBe("text");
    expect(out.file.filePath).toBe(filePath);
    expect(out.file.content).toMatch(NOTICE);
    expect(out.file.numLines).toBe(1);
  });

  it("Read of a notebook", async () => {
    const filePath = join(proj, "docs", "nb.ipynb");
    const out = await withheld(
      "Read",
      { file_path: filePath },
      {
        type: "notebook",
        file: {
          filePath,
          cells: [
            {
              cellType: "code",
              source: "print('private notes')",
              cell_id: "c1",
              language: "python",
              execution_count: 1,
              outputs: [{ output_type: "stream", text: "private notes" }],
            },
            { cellType: "markdown", source: "# private notes", cell_id: "c2" },
          ],
        },
      },
    );
    expect(out.type).toBe("notebook");
    expect(out.file.cells.map((c: any) => c.cellType)).toEqual(["code", "markdown"]);
    expect(out.file.cells.map((c: any) => c.cell_id)).toEqual(["c1", "c2"]);
    expect(out.file.cells[0].language).toBe("python");
    expect(out.file.cells[0].outputs).toEqual([]);
    expect(out.file.cells[0].source).toMatch(NOTICE);
  });

  it("Read of an image: a text read with the note, the image itself gone", async () => {
    const filePath = join(proj, "docs", "pic.png");
    const out = await withheld(
      "Read",
      { file_path: filePath },
      { type: "image", file: { base64: "iVBORw0KGgoAAAANSUhEUgAAAAEAAAAB", type: "image/png", originalSize: 70 } },
    );
    expect(out).toEqual({ type: "text", file: { filePath, content: expect.stringMatching(NOTICE), numLines: 1, startLine: 1, totalLines: 1 } });
  });

  it("Bash", async () => {
    const out = await withheld("Bash", { command: "cat docs/private.md" }, { stdout: "private notes", stderr: "", interrupted: false, isImage: false });
    expect(out.stdout).toMatch(NOTICE);
    expect(out.interrupted).toBe(false);
    expect(out.isImage).toBe(false);
  });
});
