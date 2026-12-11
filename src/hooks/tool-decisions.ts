import { createHash, randomUUID } from "node:crypto";
import { mkdirSync, readdirSync, readFileSync, renameSync, rmSync, statSync, unlinkSync } from "node:fs";
import { join } from "node:path";
import { writeFileAtomic } from "../fs-atomic.js";
import { defaultVaultHome } from "../vault/vault.js";
import type { PreDecision } from "./policy.js";

// What PreToolUse decided about a call, for its PostToolUse: the call runs
// either way, and it is its OUTPUT that is masked or withheld. Keyed by the
// call's id (`tool_use_id`) within its session; a host that sends no id is
// matched on the tool and its input instead. Consumed by PostToolUse, or by
// PostToolBatch for a call that failed (no PostToolUse fires for one); an
// entry neither took is pruned after a day.
//
// A shell call run in the background hands its decision on to its task, by
// the task's id: the reads of that task's output (a Read of `<id>.output`,
// TaskOutput, BashOutput) apply it, each of them (it is not consumed).

const MAX_AGE_MS = 24 * 60 * 60_000;
const ACTIONS = new Set<PreDecision["action"]>(["mask-output", "withhold-output", "warn"]);

export const decisionsDir = (home = defaultVaultHome()): string => join(home, "decisions");

function decisionPath(input: Record<string, any>): string | undefined {
  const session = typeof input.session_id === "string" ? input.session_id : "";
  const id = typeof input.tool_use_id === "string" && input.tool_use_id ? input.tool_use_id : undefined;
  let call: string;
  if (id) call = `id:${id}`;
  else {
    let args: string;
    try {
      args = JSON.stringify(input.tool_input ?? null);
    } catch {
      return undefined;
    }
    call = `input:${String(input.tool_name ?? "")}\0${args}`;
  }
  return join(decisionsDir(), `${createHash("sha256").update(`${session}\0${call}`).digest("hex")}.json`);
}

const taskPath = (session: string, id: string): string => join(decisionsDir(), `${createHash("sha256").update(`${session}\0task:${id}`).digest("hex")}.json`);

function prune(dir: string): void {
  const now = Date.now();
  for (const name of readdirSync(dir)) {
    const path = join(dir, name);
    try {
      if (now - statSync(path).mtimeMs > MAX_AGE_MS) rmSync(path, { force: true });
    } catch {
      // Taken by its PostToolUse meanwhile.
    }
  }
}

/** Remember a PreToolUse decision for the call's PostToolUse. */
export function saveToolDecision(input: Record<string, any>, decision: PreDecision): void {
  const path = decisionPath(input);
  if (path) save(path, decision);
}

/** Hand a background shell call's decision on to its task (by the task's id). */
export function saveTaskDecision(session: string, id: string, decision: PreDecision): void {
  save(taskPath(session, id), decision);
}

// The ids of the background task whose output a call reads.
function taskIds(input: Record<string, any>): string[] {
  const args = input.tool_input ?? {};
  const ids = [args.task_id, args.bash_id, args.shell_id, args.taskId].filter((v): v is string => typeof v === "string" && v.length > 0);
  for (const path of [args.file_path, args.path]) {
    const m = typeof path === "string" ? /([^/\\]+)\.output$/.exec(path) : null;
    if (m) ids.push(m[1]!);
  }
  return ids;
}

/** The decision a background task's output carries, for a call that reads it; kept. */
export function taskDecision(input: Record<string, any>): PreDecision | undefined {
  const session = typeof input.session_id === "string" ? input.session_id : "";
  for (const id of taskIds(input)) {
    try {
      const entry = JSON.parse(readFileSync(taskPath(session, id), "utf8"));
      if (!ACTIONS.has(entry?.action) || typeof entry.reason !== "string" || !Number.isFinite(entry.createdAt)) return UNREADABLE;
      if (Date.now() - entry.createdAt > MAX_AGE_MS) continue;
      return { action: entry.action, reason: entry.reason };
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") continue;
      return UNREADABLE;
    }
  }
  return undefined;
}

function save(path: string, decision: PreDecision): void {
  const dir = decisionsDir();
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  try {
    prune(dir);
  } catch {
    // Housekeeping only.
  }
  writeFileAtomic(path, JSON.stringify({ action: decision.action, reason: decision.reason, createdAt: Date.now() }), 0o600);
}

// A decision was recorded and cannot be read back: the most cautious that
// still lets the output through.
const UNREADABLE: PreDecision = { action: "mask-output", reason: "secretgate: the check made before this call ran could not be read back" };

/** The decision PreToolUse recorded for this call, taken (removed); undefined when there is none. */
export function takeToolDecision(input: Record<string, any>): PreDecision | undefined {
  const path = decisionPath(input);
  if (!path) return undefined;
  const claimed = `${path}.${randomUUID()}.tmp`;
  try {
    // Claim before reading, as for pending prompts: a call is answered once.
    renameSync(path, claimed);
  } catch {
    return undefined;
  }
  try {
    const entry = JSON.parse(readFileSync(claimed, "utf8"));
    if (!ACTIONS.has(entry?.action) || typeof entry.reason !== "string" || !Number.isFinite(entry.createdAt)) return UNREADABLE;
    if (Date.now() - entry.createdAt > MAX_AGE_MS) return undefined;
    return { action: entry.action, reason: entry.reason };
  } catch {
    return UNREADABLE;
  } finally {
    try {
      unlinkSync(claimed);
    } catch {
      // Already gone.
    }
  }
}
