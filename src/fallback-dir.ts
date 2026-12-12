import { createHash } from "node:crypto";
import { lstatSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { defaultVaultHome } from "./vault/vault.js";

// Where what secretgate writes for a moment goes when the home cannot take
// it (read-only, owned by another user, being removed): a private directory
// of this user's, for this home, under the system's temp directory. Only
// what holds nothing secret goes there: a masked prompt copy, a resend signal.
export function homeFallbackDir(home = defaultVaultHome()): string {
  const id = createHash("sha256").update(resolve(home)).digest("hex").slice(0, 16);
  return join(tmpdir(), `secretgate-pending-${process.getuid?.() ?? "user"}-${id}`);
}

/** A real directory (not a link), this user's, that no one else can read or write. */
export function ownPrivateDir(dir: string): boolean {
  const st = lstatSync(dir, { throwIfNoEntry: false });
  if (!st?.isDirectory() || st.isSymbolicLink()) return false;
  return (st.mode & 0o077) === 0 && (process.getuid === undefined || st.uid === process.getuid());
}
