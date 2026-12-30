import { describe, expect, it } from "vitest";
import { scan } from "../../src/engine/scanner.js";
import { medianCpuMs } from "../timing.js";

// Where a value starts and ends, when what surrounds it is not a space.
// Built by joining, so the repository holds no credential-shaped literal.
const first = ["Xk9mQ2", "vL7pR4tY6h"].join("");
const second = ["Bw3nZ8", "cJ5dF1gK0s"].join("");
const url = (password: string, host: string, scheme = "postgres") => `${scheme}://app:${password}@${host}/main`;
const secrets = (text: string) => scan(text).map((f) => f.secret);

describe("credentials in URLs", () => {
  it("finds every one of several URLs with no space between them", () => {
    const text = JSON.stringify({ db: url(first, "h1"), cache: url(second, "h2", "redis") });
    expect(secrets(text)).toEqual(expect.arrayContaining([first, second]));
  });

  it("takes the password up to the last @, as URL parsers do", () => {
    for (const mark of ["@", ":"]) {
      const password = `${first}${mark}${second}`;
      expect(secrets(url(password, "h1")), mark).toContain(password);
    }
  });
});

describe("what only looks like credentials", () => {
  it("a port, and an address in the query", () => {
    for (const text of [
      "https://localhost:8080?contact=mailto:dev@example.org",
      "http://localhost:3000?email=dev@example.org",
      "http://localhost:3000#dev@example.org",
    ])
      expect(secrets(text), text).toEqual([]);
    expect(secrets(url("8080", "h1").replace("8080", `${first}?x`))).toHaveLength(1);
  });

  it("the -u of the command after curl's", () => {
    const user = "app:developers";
    for (const sep of [";", " |", " &&", " ||"]) {
      expect(secrets(`curl -s localhost${sep} docker run -u ${user} first${sep} docker run -u 1000:1000 second`), sep).toEqual([]);
      expect(secrets(`curl -s localhost${sep} curl -u app:${first} h1`), sep).toHaveLength(1);
    }
  });

  it("a mark inside a quoted argument of curl's ends nothing", () => {
    for (const data of [`-d 'a; b'`, `-d "a; b | c"`, `-d \\"a; b\\"`, `-d "{\\"a\\":\\"x; y\\"}"`, `-H "it's; on"`, "http://h1/?a=1&b=2"])
      expect(secrets(`curl ${data} -u app:${first} http://h1`), data).toHaveLength(1);
  });
});

describe("curl's own credentials", () => {
  it("finds the -u of each command of a line", () => {
    const text = `curl -u app:${first} http://h1 && curl -u app:${second} http://h2`;
    const found = secrets(text).join(" ");
    expect(found).toContain(first);
    expect(found).toContain(second);
  });

  it("stays linear on a text that names curl over and over", () => {
    const text = (n: number) => "curl=".repeat(n);
    const small = medianCpuMs(() => scan(text(4000)), 3);
    const large = medianCpuMs(() => scan(text(32_000)), 3);
    // 8 times the text: 64 times the work when it was quadratic.
    expect(large).toBeLessThan(Math.max(small, 1) * 24);
  });
});

describe("values after an escape, before a separator", () => {
  it("decodes base64 that follows an escaped newline or a colour code", () => {
    const encoded = Buffer.from(`token ${["ghp_", "aB3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0dF6hJ9"].join("")}`).toString("base64");
    for (const lead of ["\\n", "\\r\\n", "\\t", "\u001b[32m"]) expect(scan(`log:${lead}${encoded}`).length, JSON.stringify(lead)).toBeGreaterThan(0);
  });

  it("ends a named value at the next query parameter or closing tag", () => {
    expect(secrets(`GET /v1?api_key=${first}${second}&page=2`)).toContain(`${first}${second}`);
    expect(secrets(`<api_key>${first}${second}</api_key>`).join()).not.toContain("</");
  });
});
