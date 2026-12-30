import { expect, it } from "vitest";
import { byteDecoder, encodeBytes } from "../src/bytes.js";

const through = (bytes: Buffer, step: number): Buffer => {
  const decoder = byteDecoder();
  let text = "";
  for (let i = 0; i < bytes.length; i += step) text += decoder.write(bytes.subarray(i, i + step));
  return Buffer.from(encodeBytes(text + decoder.end()));
};

it("every byte comes back, whatever the chunks", () => {
  const all = Buffer.from(Array.from({ length: 66_000 }, (_, i) => (i * 7919 + (i >> 8)) % 256));
  const samples = [
    all,
    Buffer.from("\ufeffcaf\u00e9 \u4e2d\u6587 \ud83d\ude00\r\n"),
    Buffer.from([0x63, 0x61, 0x66, 0xe9]),
    Buffer.from([0xf0, 0x9f, 0x98]),
    Buffer.from([0xed, 0xb2, 0x80, 0xc0, 0x80, 0xff]),
  ];
  for (const bytes of samples)
    for (const step of [1, 3, 4096]) expect(through(bytes, step).equals(bytes), `${bytes.subarray(0, 6).toString("hex")} by ${step}`).toBe(true);
});

it("text is decoded as text, a byte that is none next to a pair stays apart", () => {
  const decoder = byteDecoder();
  expect(decoder.write(Buffer.from("caf\u00e9 \ud83d\ude00"))).toBe("caf\u00e9 \ud83d\ude00");
  expect(through(Buffer.concat([Buffer.from("\ud83d\ude00"), Buffer.from([0x80, 0x41])]), 2).toString("hex")).toBe("f09f98808041");
});
