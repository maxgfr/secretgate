import { createHash, randomUUID } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, unlinkSync } from "node:fs";
import { join } from "node:path";
import { homeFallbackDir, ownPrivateDir } from "./fallback-dir.js";
import { writeFileAtomic } from "./fs-atomic.js";
import { signalPendingPrompt } from "./run/signal.js";
import { redactTextSafely } from "./redact.js";
import { SCAN_DEADLINE_MS } from "./hooks/scan-budget.js";
import { Vault, defaultVaultHome } from "./vault/vault.js";

const TTL_MS = 30 * 60_000;

function pendingName(session: string): string {
  const id = process.env.SECRETGATE_RUN_ID;
  const key = id && /^[a-f0-9]{32}$/.test(id) ? id + "\0" + session : session;
  return createHash("sha256").update(key).digest("hex") + ".json";
}

function pendingPath(session: string): string {
  return join(defaultVaultHome(), "pending", pendingName(session));
}

// Where a copy goes when the home cannot take it (read-only, being removed):
// see homeFallbackDir. The copy is masked: nothing secret is in it. `go` looks in both.
export function pendingFallbackDir(home = defaultVaultHome()): string {
  return homeFallbackDir(home);
}

function fallbackPath(session: string, create = false): string | undefined {
  const dir = pendingFallbackDir();
  if (create) mkdirSync(dir, { recursive: true, mode: 0o700 });
  return ownPrivateDir(dir) ? join(dir, pendingName(session)) : undefined;
}

/**
 * Save the masked copy of a prompt for the resend. `masked`, when given, is
 * that copy already built (masked, with what could not be scanned or must not
 * be sent withheld); otherwise `prompt` is masked here. `scopeOnly`: the copy
 * only withholds what the project scope keeps out (made while secretgate is
 * paused, and resent while it is).
 */
export function savePendingPrompt(session: string, prompt: string, automatic = true, masked?: string, scopeOnly = false): boolean {
  const entry = JSON.stringify({
    masked: masked ?? redactTextSafely(prompt, new Vault(), "prompt:pending", { deadlineMs: SCAN_DEADLINE_MS }).text,
    createdAt: Date.now(),
    ...(scopeOnly ? { scopeOnly: true } : {}),
  });
  try {
    const home = defaultVaultHome();
    // While `uninstall --purge` removes the home, a copy never makes it again.
    if (!existsSync(home) && existsSync(`${home.replace(/[\\/]+$/, "")}.uninstalling`)) throw new Error("secretgate is being uninstalled");
    mkdirSync(join(home, "pending"), { recursive: true, mode: 0o700 });
    writeFileAtomic(pendingPath(session), entry, 0o600);
  } catch (err) {
    const fallback = fallbackPath(session, true);
    if (!fallback) throw err;
    writeFileAtomic(fallback, entry, 0o600);
  }
  // The wrapper clears what the host restored of the prompt before it types `go`.
  return automatic && signalPendingPrompt(session, undefined, prompt.length);
}

export function clearPendingPrompt(session: string): void {
  try {
    const fallback = fallbackPath(session);
    if (fallback) rmSync(fallback, { force: true });
  } finally {
    rmSync(pendingPath(session), { force: true });
  }
}

export function takePendingPrompt(session: string): string | undefined {
  return takePendingCopy(session)?.masked;
}

/** The pending copy, taken (removed), and whether it is a scope-only one. */
export function takePendingCopy(session: string): { masked: string; scopeOnly: boolean } | undefined {
  const copy = takeAt(pendingPath(session));
  let fallback: string | undefined;
  try {
    fallback = fallbackPath(session);
  } catch {
    fallback = undefined;
  }
  const spare = fallback ? takeAt(fallback) : undefined;
  // Both: the home could not take the later one, or can again.
  const last = copy && spare ? (spare.createdAt > copy.createdAt ? spare : copy) : (copy ?? spare);
  return last && { masked: last.masked, scopeOnly: last.scopeOnly };
}

function takeAt(path: string): { masked: string; scopeOnly: boolean; createdAt: number } | undefined {
  try {
    const claimed = path + "." + randomUUID() + ".tmp";
    // Claim before reading: a concurrent save can create a new pending file
    // at the original path without having it removed by this consumer.
    renameSync(path, claimed);
    let raw: string;
    try {
      raw = readFileSync(claimed, "utf8");
    } finally {
      unlinkSync(claimed);
    }
    const entry = JSON.parse(raw);
    if (typeof entry?.masked !== "string" || !Number.isFinite(entry.createdAt)) return undefined;
    if (Date.now() - entry.createdAt >= TTL_MS) return undefined;
    return { masked: entry.masked, scopeOnly: entry.scopeOnly === true, createdAt: entry.createdAt };
  } catch {
    // Missing or unreadable state is not a reason to block an ordinary "go".
    return undefined;
  }
}
