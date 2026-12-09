import { expect, it, vi } from "vitest";
import { createStdinFilter } from "../../src/run/stdin-filter.js";

it("streams complete lines and buffers key blocks across chunks", () => {
  const redact = vi.fn((s: string) => s.replace("secret", "masked"));
  const notice = vi.fn();
  const filter = createStdinFilter(redact, notice);
  expect(filter.push("first sec")).toBe("");
  expect(filter.push("ret\n-----BEGIN PRIVATE KEY-----\nsec")).toBe("first masked\n");
  expect(filter.push("ret\n")).toBe("");
  expect(filter.push("-----END PRIVATE KEY-----\nlast")).toBe("-----BEGIN PRIVATE KEY-----\nmasked\n-----END PRIVATE KEY-----\n");
  expect(filter.flush()).toBe("last");
  expect(redact.mock.calls).toHaveLength(3);
  expect(notice).not.toHaveBeenCalled();
});

it("drops oversized key blocks through END and scan failures per record", () => {
  const notice = vi.fn();
  const filter = createStdinFilter(
    (s) => {
      if (s.includes("bad")) throw new Error("scan failed");
      return s;
    },
    notice,
    64,
  );
  expect(filter.push("-----BEGIN PRIVATE KEY-----\n" + "x".repeat(40) + "\n")).toBe("");
  expect(filter.push("private data\n-----END PRIVATE KEY-----\nbad\nclean\n")).toBe("clean\n");
  expect(notice).toHaveBeenCalledTimes(2);
});
