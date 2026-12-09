import { createHash, randomUUID } from "node:crypto";
import { mkdirSync, readFileSync, renameSync, rmSync, unlinkSync } from "node:fs";
import { join } from "node:path";
import { writeFileAtomic } from "./fs-atomic.js";
import { signalPendingPrompt } from "./run/signal.js";
import { defaultVaultHome } from "./vault/vault.js";

const TTL_MS = 30 * 60_000;

function pendingPath(session: string): string {
  return join(defaultVaultHome(), "pending", createHash("sha256").update(session).digest("hex") + ".json");
}

export function savePendingPrompt(session: string, masked: string, automatic = true): boolean {
  mkdirSync(join(defaultVaultHome(), "pending"), { recursive: true, mode: 0o700 });
  writeFileAtomic(pendingPath(session), JSON.stringify({ masked, createdAt: Date.now() }), 0o600);
  return automatic && signalPendingPrompt(session);
}

export function clearPendingPrompt(session: string): void {
  rmSync(pendingPath(session), { force: true });
}

export function takePendingPrompt(session: string): string | undefined {
  try {
    const path = pendingPath(session);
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
    return entry.masked;
  } catch {
    // Missing or unreadable state is not a reason to block an ordinary "go".
    return undefined;
  }
}
