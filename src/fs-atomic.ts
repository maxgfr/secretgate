import { randomBytes } from "node:crypto";
import { closeSync, fchmodSync, fchownSync, fstatSync, openSync, realpathSync, renameSync, rmSync, type Stats, statSync, writeSync } from "node:fs";

// Write with the final permissions from the very first byte — open(mode) then
// write, never write-then-chmod — and rename into place, so a reader (a hook in
// another process) sees the old file or the new one, never half of either. The
// temporary name is random and created exclusively; on any failure it is
// removed rather than left next to the target.
export function writeFileAtomic(path: string, content: string | Uint8Array, mode = 0o644, beforeRename?: () => void): void {
  write(path, content, mode, beforeRename);
}

// The staged file as open to others as the one it replaces: open() took the
// umask's bits away. Its group too, or the group's bits would go to another
// one; where that one cannot be given back, they stay as open() left them.
function keepAccess(fd: number, was: Stats): void {
  let mode = was.mode & 0o7777;
  try {
    const now = fstatSync(fd);
    if (now.gid !== was.gid) {
      try {
        fchownSync(fd, now.uid, was.gid);
      } catch {
        mode = (mode & 0o707) | (now.mode & 0o070);
      }
    }
    if ((now.mode & 0o7777) !== mode) fchmodSync(fd, mode);
  } catch {
    // A file system without permission bits.
  }
}

function write(path: string, content: string | Uint8Array, mode: number, beforeRename: (() => void) | undefined, replaced?: Stats): void {
  const tmp = `${path}.${process.pid}.${randomBytes(4).toString("hex")}.tmp`;
  const fd = openSync(tmp, "wx", mode);
  try {
    try {
      // A write can be short (a disk almost full): loop until every byte is out.
      const bytes = typeof content === "string" ? Buffer.from(content, "utf8") : content;
      for (let at = 0; at < bytes.length; ) at += writeSync(fd, bytes, at, bytes.length - at);
      if (replaced) keepAccess(fd, replaced);
    } finally {
      closeSync(fd);
    }
    beforeRename?.();
    renameSync(tmp, path);
  } catch (err) {
    rmSync(tmp, { force: true });
    throw err;
  }
}

// Rewrite a file that belongs to the USER (an agent's settings): it keeps its
// permission bits — a settings file can hold API keys behind 0600, and a
// rewrite at 0644 would open it to every account on the machine — and a
// symlink (a dotfiles checkout) is written through, not replaced by a copy the
// checkout no longer sees. `mode` is for a file that does not exist yet, and
// the umask narrows it as for any new file.
export function rewriteFileAtomic(path: string, content: string | Uint8Array, mode = 0o644, beforeRename?: () => void): void {
  let target = path;
  let was: Stats | undefined;
  try {
    target = realpathSync(path);
    was = statSync(target);
  } catch {
    // Nothing there (or a dangling link): a new file, at `path`.
  }
  write(target, content, was ? was.mode & 0o777 : mode, beforeRename, was);
}
