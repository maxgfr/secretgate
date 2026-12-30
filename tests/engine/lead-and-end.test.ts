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
      "https://example.org?to=mailto:person@example.org",
      "http://localhost:000080?email=dev@example.org",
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

  it("the -u after a command that ended without a space, or at the end of its line", () => {
    const next = "docker run -u app:developers img";
    for (const start of ["localhost;", "localhost\n", "localhost\r\n", "localhost &&\t", `-H "it's fine" localhost && `])
      expect(secrets(`curl ${start}${next}`), JSON.stringify(start)).toEqual([]);
    for (const start of ["localhost \\\n  ", "localhost\n  ", "http://h1/a;b=1 ", "\\\nhttp://h1 ", "\nhttp://h1 "])
      expect(secrets(`curl ${start}-u app:${first} h2`), JSON.stringify(start)).toHaveLength(1);
  });

  it("a mark inside a quoted argument of curl's ends nothing", () => {
    for (const data of [`-d 'a; b'`, `-d "a; b | c"`, `-d \\"a; b\\"`, `-d "{\\"a\\":\\"x; y\\"}"`, `-H "it's; on"`, "http://h1/?a=1&b=2"])
      expect(secrets(`curl ${data} -u app:${first} http://h1`), data).toHaveLength(1);
  });
});

describe("names that say what a value is", () => {
  const uuid = "7f83b165-7ff1-4daf-a75e-44af131a0bc7";
  // Passes the checksum of a card number, as one generated number in ten does.
  const id = ["4109384", "712031400"].join("");

  it("leaves a request's number, a generated id and a form's words alone", () => {
    for (const text of [
      `Idempotency-Key: ${uuid}`,
      JSON.stringify({ idempotency_key: uuid }),
      `{"event_id":${id}}`,
      `eventId: ${id}`,
      '{"password":"Contraseña"}',
      '{"resetPassword":"ResetPasswordForm"}',
      '{"autocompletePassword":"new-password"}',
    ])
      expect(secrets(text), text).toEqual([]);
  });

  it("not a value next to them, nor a card's own number", () => {
    for (const text of [
      `api_key: ${uuid}`,
      `Idempotency-Key: ${first}${second}`,
      `{"card_id":${id}}`,
      `{"card":${id}}`,
      `paid with ${id}`,
      `{"resetPassword":"ResetPassword${first}"}`,
    ])
      expect(secrets(text), text).toHaveLength(1);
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

describe("passwords no = or : names", () => {
  const p = first;
  it.each([
    `sshpass -p '${p}' ssh a@b`,
    `sshpass -p${p} ssh a@b`,
    `mysql -h db -uroot -p${p} shop`,
    `mysqldump --single-transaction -p"${p}" shop`,
    `redis-cli -h cache -a ${p} ping`,
    `docker login -u me -p ${p} ghcr.io`,
    `docker login --username me --password=${p} ghcr.io`,
    `machine api.example.org login me password ${p}`,
    `machine api.example.org\n  login me\n  password ${p}\n`,
    `<add key="ApiSecret" value="${p}" />`,
    `<property name="db.password" value="${p}"/>`,
  ])("%s", (text) => expect(secrets(text)).toContain(p));

  it("and what only stands in the same place is left alone", () => {
    for (const text of [
      "docker run --name mysql -p3306:3306 mysql:8",
      "docker run mysql -p127.0.0.1:33060:3306",
      "mysql -u root -p shop",
      'mysql -uroot -p"$MYSQL_PASSWORD" shop',
      "sshpass -p $PASS ssh a@b",
      "sshpass -f pass.txt ssh a@b",
      "echo $T | docker login -u me --password-stdin ghcr.io",
      "docker login ghcr.io -p <password>",
      "redis-cli -h cache -p 6379 --scan --pattern 'session:*'",
      "the machine will login and ask for a password whenever it restarts",
      '<add key="TokenPath" value="/var/run/secrets/token" />',
      '<add key="Theme" value="solarized-dark-v2" />',
      '<property name="db.password" value="${db.password}"/>',
    ])
      expect(secrets(text), text).toEqual([]);
  });

  it("stays linear on a text that names a command over and over", () => {
    for (const word of ["mysql ", "redis-cli ", "docker login ", "machine a login b "]) {
      const small = medianCpuMs(() => scan(word.repeat(2000)), 3);
      const large = medianCpuMs(() => scan(word.repeat(16_000)), 3);
      expect(large, word).toBeLessThan(Math.max(small, 1) * 24);
    }
  });
});
