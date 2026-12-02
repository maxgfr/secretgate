import { EventEmitter } from "node:events";
import { describe, expect, it } from "vitest";
import { readHiddenLine } from "../src/secret-prompt.js";

class FakeTty extends EventEmitter {
  isTTY = true;
  raw: boolean[] = [];
  paused = false;
  setRawMode(mode: boolean) {
    this.raw.push(mode);
  }
  setEncoding() {}
  resume() {
    this.paused = false;
  }
  pause() {
    this.paused = true;
  }
}

function prompt(input: FakeTty) {
  const written: string[] = [];
  const result = readHiddenLine("Value: ", input, (s) => written.push(s));
  return { result, written };
}

describe("readHiddenLine", () => {
  it("reads one line in raw mode, echoes none of it, and restores the terminal", async () => {
    const tty = new FakeTty();
    const { result, written } = prompt(tty);
    tty.emit("data", "abc");
    tty.emit("data", "d\u007fe\r");
    expect(await result).toBe("abce");
    expect(written.join("")).toBe("Value: \n");
    expect(tty.raw).toEqual([true, false]);
    expect(tty.paused).toBe(true);
    expect(tty.listenerCount("data")).toBe(0);
  });

  it("takes a pasted value with its newline in one chunk", async () => {
    const tty = new FakeTty();
    const { result } = prompt(tty);
    tty.emit("data", Buffer.from("pasted-value\n"));
    expect(await result).toBe("pasted-value");
  });

  it("drops escape sequences such as arrow keys", async () => {
    const tty = new FakeTty();
    const { result } = prompt(tty);
    tty.emit("data", "ab");
    tty.emit("data", "\u001b[D");
    tty.emit("data", "c\r");
    expect(await result).toBe("abc");
  });

  it.each([["\u0003"], ["\u0004"]])("is cancelled by %j", async (key) => {
    const tty = new FakeTty();
    const { result } = prompt(tty);
    tty.emit("data", key);
    expect(await result).toBeUndefined();
    expect(tty.raw).toEqual([true, false]);
  });

  it("reads nothing when the input is not a terminal, so a pipe or an agent's shell never hangs", async () => {
    const tty = new FakeTty();
    tty.isTTY = false;
    const { result, written } = prompt(tty);
    expect(await result).toBeUndefined();
    expect(written).toEqual([]);
    expect(tty.raw).toEqual([]);
  });
});
