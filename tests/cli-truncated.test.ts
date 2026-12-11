import { describe, expect, it } from "vitest";
import { truncatedJsonString } from "../src/cli.js";

// A hook event cut at the read cap: what was read of the prompt is masked and
// resent (the rest withheld), never dropped.
describe("truncatedJsonString", () => {
  it("reads a string cut short, dropping an escape cut in two", () => {
    expect(truncatedJsonString('{"session_id":"s","prompt":"hello\\nwor', "prompt")).toBe("hello\nwor");
    expect(truncatedJsonString('{"prompt":"a\\\\', "prompt")).toBe("a\\");
    expect(truncatedJsonString('{"prompt":"a\\', "prompt")).toBe("a");
    expect(truncatedJsonString('{"prompt":"a\\u00', "prompt")).toBe("a");
    expect(truncatedJsonString('{"prompt":"a\\u00e9b', "prompt")).toBe("aéb");
    expect(truncatedJsonString('{"prompt":"whole","x":1', "prompt")).toBe("whole");
    expect(truncatedJsonString('{"session_id":"s"', "prompt")).toBeUndefined();
  });
});
