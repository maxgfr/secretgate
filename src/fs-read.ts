import { closeSync, constants, fstatSync, openSync, readSync, statSync } from "node:fs";

/**
 * The content of a regular file of at most `max` bytes; undefined for a larger
 * one, a folder, a device or a pipe, which are never read: one could keep a
 * reader waiting, or never end. Throws what the file system answers.
 */
export function readRegularFile(path: string, max: number): Buffer | undefined {
  const found = statSync(path);
  if (!found.isFile() || found.size > max) return undefined;
  // It may have been replaced since: not waiting for a pipe's other end, and looked at again.
  const fd = openSync(path, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0));
  try {
    const opened = fstatSync(fd);
    if (!opened.isFile() || opened.size > max) return undefined;
    const chunks: Buffer[] = [];
    let total = 0;
    for (;;) {
      const chunk = Buffer.allocUnsafe(Math.max(64 * 1024, opened.size - total + 1));
      const read = readSync(fd, chunk, 0, chunk.length, null);
      if (read === 0) return Buffer.concat(chunks);
      total += read;
      if (total > max) return undefined;
      chunks.push(chunk.subarray(0, read));
    }
  } finally {
    closeSync(fd);
  }
}
