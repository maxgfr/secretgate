// A hidden, single-line prompt on the user's terminal, for `secretgate allow`
// with no value: the value is typed or pasted without being echoed, and stays
// out of argv, shell history, `ps` and an agent's tool calls.

/** The part of a TTY input stream the prompt uses (process.stdin, or a fake in tests). */
export interface HiddenInput {
  isTTY?: boolean;
  setRawMode?: (mode: boolean) => unknown;
  setEncoding?: (encoding: BufferEncoding) => unknown;
  on(event: "data", listener: (chunk: string | Buffer) => void): unknown;
  off(event: "data", listener: (chunk: string | Buffer) => void): unknown;
  resume(): unknown;
  pause(): unknown;
}

/**
 * Read one line from a terminal without echoing it. Resolves to the line, or
 * to `undefined` when the input is not a terminal (nothing is read: a pipe or
 * an agent's shell must not hang) or when the user cancels (Ctrl-C, Ctrl-D on
 * an empty line).
 */
export function readHiddenLine(prompt: string, input: HiddenInput, write: (s: string) => void): Promise<string | undefined> {
  if (!input.isTTY || typeof input.setRawMode !== "function") return Promise.resolve(undefined);
  const setRawMode = input.setRawMode.bind(input);
  return new Promise((resolve) => {
    let value = "";
    const finish = (result: string | undefined) => {
      input.off("data", onData);
      setRawMode(false);
      input.pause();
      write("\n");
      resolve(result);
    };
    const onData = (chunk: string | Buffer) => {
      for (const ch of String(chunk)) {
        if (ch === "\r" || ch === "\n") return finish(value);
        if (ch === "\u0003") return finish(undefined);
        // An escape sequence (arrow keys…) arrives as one chunk: drop the rest.
        if (ch === "\u001b") break;
        if (ch === "\u0004") {
          if (value === "") return finish(undefined);
          continue;
        }
        if (ch === "\u007f" || ch === "\b") {
          value = [...value].slice(0, -1).join("");
          continue;
        }
        if (ch < " ") continue;
        value += ch;
      }
    };
    write(prompt);
    input.setEncoding?.("utf8");
    setRawMode(true);
    input.on("data", onData);
    input.resume();
  });
}
