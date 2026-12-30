import { isAllowedPath, isAllowedValue, isDisabledRule, type UserAllowlist } from "./allowlist.js";
import { shannonEntropy } from "./entropy.js";
import { luhnValid } from "./luhn.js";
import { pragmaAllowedLines } from "./pragma.js";
import { GLOBAL_ALLOWLIST, type GenAllowlist, PATH_RULES, RULES } from "./rules.gen.js";

export interface Finding {
  ruleId: string;
  match: string;
  secret: string;
  /** span of the SECRET (not the whole match) in the scanned text */
  start: number;
  end: number;
  entropy: number;
  /** 0-based line index of the secret start */
  line: number;
  /** Set when the secret was found DECODED: the span is the encoded string as
   *  written, the rule the one that matched its decoded value. */
  encoding?: Encoding;
}

export type Encoding = "base64" | "base64url" | "hex" | "percent";

export interface ScanConfig {
  /** enables path-based allowlists (upstream global + user globs) */
  sourcePath?: string;
  allowlist?: UserAllowlist;
  /**
   * Wall-clock budget in ms. Running all rules over a large adversarial payload
   * (every keyword present unlocks all rules) is linear but slow; without a
   * budget a crafted input could stall a hook past the agent's timeout, which
   * is fail-open. When set, scan throws ScanBudgetError past the budget so the
   * hook fails CLOSED (block/deny/withhold). Left unset for the offline `scan`
   * CLI, which may take its time over a whole repo.
   */
  deadlineMs?: number;
  /**
   * Honor inline `gitleaks:allow` / `pragma: allowlist secret` pragmas (default true).
   * Right for scanning your own files; wrong for text on its way to a model —
   * a fetched page or tool output could mark its own secret as allowed.
   */
  pragmas?: boolean;
}

// Thrown when a scan exceeds its wall-clock budget — callers in the hook path
// treat this like any other failure and fail closed.
export class ScanBudgetError extends Error {
  constructor(ms: number) {
    super(`scan exceeded its ${ms}ms budget`);
    this.name = "ScanBudgetError";
  }
}

// secretgate's own placeholders are ALREADY-redacted text — they must never be
// re-detected as secrets, or the loop breaks: a resent redacted prompt would
// re-block, and writing a placeholder back would be flagged.
//
// The shape is exact: the 12 hexadecimal digits a placeholder has (16 only
// after a collision of two of them, which the vault resolves; such a one is
// treated as ordinary text here and redacted again, which the restore
// undoes), and no hexadecimal digit right after — a placeholder must not
// swallow the first characters of a value written behind it.
const PLACEHOLDER = /SECRETGATE_[0-9a-f]{12}(?![0-9a-f])/g;
// What a wider rule takes with a token without it being part of any secret:
// a separator or two (the dot that ends a sentence, a quote, `=`, `__`). The
// allowance is short and closed: a letter, a digit, any other symbol, or a
// longer run is material — a password can be made of punctuation.
const SEPARATORS_ONLY = /^[\s"'`.,;:=_\-()[\]{}<>|/\\]{0,3}$/;
const hasMaterial = (text: string): boolean => !SEPARATORS_ONLY.test(text);
// A placeholder, alone or with the separators a wider rule captures around a
// token: `key: ghp_….` is redacted to `key: SECRETGATE_….`, and the generic
// rule, which took the dot with the token, must not see a new secret in it.
// Anything more around the placeholder is material of its own: the value is
// redacted whole (a forged `SECRETGATE_…` in front of a real password hides
// nothing), and the restore resolves the placeholder inside.
/** `text` with each placeholder replaced by filler of the same length: what
 *  may be read as CONTEXT (see scan). */
const blanked = (text: string): string => (text.includes("SECRETGATE_") ? text.replace(PLACEHOLDER, (p) => "_".repeat(p.length)) : text);

function alreadyRedacted(secret: string): boolean {
  if (!secret.includes("SECRETGATE_")) return false;
  const rest = secret.replace(PLACEHOLDER, "");
  return rest.length < secret.length && !hasMaterial(rest);
}

interface CompiledAllowlist {
  condition: "AND" | "OR";
  regexTarget: "match" | "line" | "secret";
  regexes: RegExp[];
  stopwords: string[];
  paths: RegExp[];
}

interface CompiledRule {
  id: string;
  /** the whole pattern; `re` is what the engine runs of it (see splitLead) */
  source: string;
  re: RegExp;
  /** how many characters of a name `re` leaves out before its match */
  lead: number;
  /** the command a match has to follow, for a pattern `re` holds without it (see splitCommand) */
  command?: RegExp;
  entropy?: number;
  secretGroup?: number;
  keywords: string[];
  allowlists: CompiledAllowlist[];
  /** when set, the rule only applies to files whose path matches */
  scope?: RegExp;
  /** extra deterministic gate for built-in rules (e.g. Luhn for cards) */
  post?: (secret: string) => boolean;
  /** same, but for gates that need the surrounding match (e.g. the URL username) */
  postMatch?: (secret: string, match: string) => boolean;
}

// An allowlist's pattern is only asked whether it matches somewhere. Several
// start on a run (`[\w.-]+:`), tried again from each of its characters: against
// a value of 64 KB after `key:` (a certificate, a kubeconfig), 15 seconds.
// Whatever a run holds, its last character is enough to say yes, and what has
// to stand before `:jar:` is looked for once it is found (Node 20 looks behind at
// every character when that comes first): the same answer, sooner.
const RUN_AT_START = /^(\[(?:\\.|[^\]\\])+\]|\.)\+(?!\?)/;
const RUNS_WITHIN: Array<[string, string]> = [
  ["|[a-z0-9-]*?api[a-z0-9-]*?:jar:|", "|:jar:(?<=api[a-z0-9-]*:jar:)|"],
  ...["[A-Z_]", "[a-z_]", "[A-Z.]", "[a-z.]"].map((c): [string, string] => [`${c}+=\\n${c}+=`, `${c}=\\n${c}+=`]),
];
function askedOnly(source: string): string {
  return RUNS_WITHIN.reduce((s, [run, asked]) => s.replace(run, () => asked), source.replace(RUN_AT_START, "$1"));
}

/** Every allowlist pattern, as the rules have it and as the engine asks it, for the tests. */
export function allowlistPatterns(): Array<{ id: string; upstream: RegExp; asked: RegExp }> {
  return RULES.flatMap((r) =>
    (r.allowlists ?? []).flatMap((a) =>
      (a.regexes ?? []).map((x) => ({ id: r.id, upstream: new RegExp(x.source, x.flags), asked: new RegExp(askedOnly(x.source), x.flags) })),
    ),
  );
}

function compileAllowlist(a: GenAllowlist): CompiledAllowlist {
  return {
    condition: a.condition === "AND" ? "AND" : "OR",
    regexTarget: a.regexTarget ?? "secret",
    regexes: (a.regexes ?? []).map((r) => new RegExp(askedOnly(r.source), r.flags)),
    stopwords: a.stopwords ?? [],
    paths: (a.paths ?? []).map((r) => new RegExp(r.source, r.flags)),
  };
}

// Card numbers: gitleaks ships no PAN rule (too FP-prone on bare regex), so this
// is a secretgate built-in, gated by BOTH a Luhn checksum and a major-network
// IIN prefix. One random run of 16 digits in some hundred passes both, so a bare
// number that its name says is an identifier is left out (see namedIdentifier).
const IIN = /^(?:4\d{12}(?:\d{3})?|5[1-5]\d{14}|2(?:22[1-9]|2[3-9]\d|[3-6]\d{2}|7[01]\d|720)\d{12}|3[47]\d{13}|6(?:011|5\d{2})\d{12})$/;

// Placeholder-ish values that appear in docs/examples and are NOT real secrets.
// Applied to the URL-credential and password rules to keep false positives low.
const PLACEHOLDER_WORDS = new Set([
  "password",
  "passwd",
  "pass",
  "secret",
  "changeme",
  "change-me",
  // What a form's `autocomplete` says, and the word itself in a translation file.
  "new-password",
  "current-password",
  "contraseña",
  "passwort",
  "kennwort",
  "senha",
  "wachtwoord",
  "lösenord",
  "пароль",
  "example",
  "examplepassword",
  "test",
  "testpassword",
  "token",
  "your_password",
  "yourpassword",
  "admin",
  "root",
  "user",
  "username",
  "guest",
  "none",
  "null",
  "redacted",
  "hunter2",
  "placeholder",
]);

// Strip one layer of matching surrounding quotes. Rule capture groups are not
// consistent about them — secretgate's own password-assignment captures the
// bare value, while several gitleaks-derived rules (hashicorp-tf-password
// among them) capture the quotes too. Without this, a placeholder check would
// pass for one rule and fail for the other on identical text.
function unquote(v: string): string {
  const first = v[0];
  if ((first === '"' || first === "'" || first === "`") && v.length >= 2 && v[v.length - 1] === first) {
    return v.slice(1, -1);
  }
  return v;
}

// A value that is ENTIRELY an interpolation is a reference TO a secret, never
// the secret: the real value lives in the environment, the vault or the config
// object. `${VAR}` was already handled, but the anchor demanded a bare word,
// so anything with a dot, a colon or a call slipped through — and
// `apikey: `${this.supabaseKey}`` is what every bundled JS file looks like.
// Each pattern is anchored end to end on purpose: a secret that merely
// CONTAINS `$` or `{` stays a secret.
function looksLikeInterpolation(v: string): boolean {
  return (
    /^\$\{[^{}]*\}$/.test(v) || // ${VAR}, ${this.key}, ${env:DB_PASSWORD}
    /^\$\([^()]*\)$/.test(v) || // $(cat /run/secrets/db)
    /^#\{.*\}$/.test(v) || // Ruby / CoffeeScript #{...}
    /^\{\{.*\}\}$/.test(v) || // Jinja / Go / Handlebars {{ ... }}
    /^\{[A-Za-z_][\w.]*\}$/.test(v) || // Python str.format {settings.api_key}
    /^%\([A-Za-z_]\w*\)[a-z]$/.test(v) || // printf mapping %(db_password)s
    /^<%=?[\s\S]*%>$/.test(v) // ERB / EJS <%= ... %>
  );
}

function looksLikePlaceholder(raw: string): boolean {
  const v = unquote(raw);
  const low = v.toLowerCase();
  if (PLACEHOLDER_WORDS.has(low)) return true;
  if (/^[*x•.\-_]+$/.test(v)) return true; // masked ***, xxxx, ----
  if (/^\$\{?[a-z_][\w]*\}?$/i.test(v)) return true; // ${VAR} / $VAR interpolation
  if (looksLikeInterpolation(v.trim())) return true;
  if (/^%[a-z_]+%$/i.test(v)) return true; // %VAR%
  if (/^<[^>]+>$/.test(v)) return true; // <your-password>
  if (/^[a-z]+$/.test(low) && new Set(low).size <= 3) return true; // aaaa, abcabc
  return false;
}

// A quoted FILESYSTEM PATH is not a credential. `pwd` sits in the
// password-assignment keyword set because it abbreviates "password", but on a
// developer machine it is far more often POSIX print-working-directory, whose
// output is a path: `pwd = "/private/var/folders/pz/T/TestTmpDir/001"` in Go
// test output was the motivating false positive, being long and mixed-case
// enough to clear the entropy gate. (That example is written as a REAL path
// rather than an elided one on purpose — the repo self-scan reads this
// comment, so an ellipsis here would trip the very rule it documents.)
//
// The test is deliberately narrow, because a secret must not hide behind it:
// the value has to START with a path root, contain at least two separators,
// and consist ONLY of conservative path characters. That last clause is what
// carries the safety — base64/base64url secrets use `+`, `=` and often `%`,
// and real passwords lean on the punctuation this charset excludes. A
// credential that satisfies all three conditions would have to be a
// slash-heavy, punctuation-free string that is already indistinguishable from
// a pathname.
function looksLikeFilesystemPath(raw: string): boolean {
  const v = unquote(raw);
  if (!/^(?:\/|\.\.?\/|~\/|[A-Za-z]:[\\/])/.test(v)) return false;
  const separators = (v.match(/[\\/]/g) ?? []).length;
  if (separators < 2) return false;
  // `:` is admitted for the Windows drive prefix; it costs nothing elsewhere
  // because the root anchor above already had to match, and neither base64 nor
  // base64url uses it.
  return /^[A-Za-z0-9._\-\\/: ]+$/.test(v);
}

// ---------------------------------------------------------------- context
// A false redaction costs little (the value is restored locally) and a miss is
// a leak, so a finding is dropped only when the text makes it CERTAIN that the
// value is public or not a credential. What the value looks like (dictionary
// words, a masked middle, an EXAMPLE suffix) is never enough: somebody's real
// password looks like that too.
//
// The two rules that trust a NAME (`generic-api-key` and `password-assignment`
// flag whatever follows a credential-sounding word) read the name the value
// is assigned to: the words right before the operator, on the same line. Only
// that name counts — a neighbouring `"public_key": …` says nothing about the
// `"private_key"` next to it.
const NAME_TRUSTING_RULES = new Set(["generic-api-key", "password-assignment"]);

// A terminal's colour code, as printed or as a JSON string or a source writes it.
const ESC = "(?:\\x1b|\\\\(?:u001b|x1b|033|e))";
const COLOUR = `${ESC}\\[[\\d;]{0,20}[A-Za-z]`;
const NAME_TO_VALUE = new RegExp(`(?:[\\s"'\`=:>,|?\\\\]|${COLOUR})+$`);

function assignedName(text: string, lineStart: number, valueStart: number): string[] {
  const before = text.slice(Math.max(lineStart, valueStart - 160), valueStart);
  const head = before.replace(NAME_TO_VALUE, "");
  const phrase = /[\w.\- \t]*$/.exec(head)![0];
  return phrase.split(/[ \t]+/).filter((w) => w !== "");
}

const alnum = (v: string): string => v.toLowerCase().replace(/[^a-z0-9]/g, "");

// Every word one of those rules fires on names a credential. The list is the
// rules' own keywords, read from them: a second, hand-written list falls
// behind (it once lacked `pwd`, and `cache_key_pwd` went unflagged).
let nameKeywords: string[] | undefined;
export function nameTrustingKeywords(): string[] {
  nameKeywords ??= [...new Set(COMPILED.filter((r) => NAME_TRUSTING_RULES.has(r.id)).flatMap((r) => r.keywords))];
  return nameKeywords;
}
const namesACredential = (text: string): boolean => {
  const low = text.toLowerCase();
  return nameTrustingKeywords().some((k) => low.includes(k));
};

// The one name that exempts a value is the one that SAYS the value is public:
// a public key (upstream already allowlists `public_key`; this reads the same
// statement in "Public key …:" and in upper case). A "cache key" or a
// "fingerprint" says what a value is for, not that it may be shown — an HMAC
// key for a cache is a `cache_key` too. And any credential keyword elsewhere
// in the name takes the exemption back: `public_key_pwd`, `api public key`.
const PUBLIC_NAME = /pub(?:lic)?[ _.-]?key(s?)(?![a-z])/i;

function namedPublic(name: string[]): boolean {
  // The last few words: "Public key ping-sha256".
  const label = name.slice(-3).join(" ");
  const m = PUBLIC_NAME.exec(label);
  return m !== null && !namesACredential(`${label.slice(0, m.index)} ${label.slice(m.index + m[0].length)}`);
}

// A Stripe publishable key is made to be shipped to browsers. The prefix alone
// does not prove it (another vendor's secret may start the same way): the
// whole value has to have that shape, and its name has to say public or
// publishable while naming no other credential (`secret_key = "pk_live_…"`
// and `api_key = "pk_live_…"` are flagged).
function publishableByName(value: string, name: string[]): boolean {
  if (!/^pk_(?:test|live)_[A-Za-z0-9]+$/.test(value)) return false;
  const label = name.slice(-3).join(" ");
  const says = /publi(?:c|shable)/i.exec(label);
  if (says === null) return false;
  const rest = `${label.slice(0, says.index)} ${label.slice(says.index + says[0].length)}`.replace(/key/i, "");
  return !namesACredential(rest);
}

// Names a generated number, and nothing that a card is paid with.
const IDENTIFIER = /(?:^id|[_-]id|[a-z0-9]Id|[A-Z]ID|_ID)$/;
const PAYMENT = /card|pan(?![a-z])|cc|credit|debit|pay|bill|account|acct|number/i;
function namedIdentifier(value: string, name: string[]): boolean {
  const last = name[name.length - 1];
  return last !== undefined && /^\d+$/.test(value) && IDENTIFIER.test(last) && !name.some((w) => PAYMENT.test(w));
}

const UUID = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i;
// The part of a page a name in a table of names stands for (`"resetPassword": "ResetPasswordForm"`).
const PAGE_PART = /^(?:form|page|screen|view|modal|dialog|button|field|input|component|controller|title|label)$/;

function notASecretInContext(secret: string, name: string[]): boolean {
  const value = unquote(secret);
  // The "value" is the name again: a `…KeysLength` variable that is assigned
  // the `.length` of the keys. (Spelled out, that line would trip gitleaks'
  // generic rule when it scans this file.)
  const last = name[name.length - 1];
  if (last !== undefined && alnum(last).length >= 6 && alnum(last) === alnum(value)) return true;
  if (last !== undefined && alnum(last).length >= 6 && alnum(value).startsWith(alnum(last)) && PAGE_PART.test(alnum(value).slice(alnum(last).length)))
    return true;
  // A request's own number, made anew for each.
  if (last !== undefined && alnum(last).endsWith("idempotencykey") && UUID.test(value)) return true;
  return publishableByName(value, name) || namedPublic(name);
}

// GitHub tokens are random base62 followed by a checksum. Thirty-odd random
// characters repeat one of them eight times in a row about once in 10^11
// tokens; documentation examples (`ghp_…00000000`) do it by design.
const GITHUB_TOKEN_RULES = new Set(["github-pat", "github-fine-grained-pat", "github-oauth", "github-app-token", "github-refresh-token"]);
const EIGHT_IN_A_ROW = /(.)\1{7}/;

const CARD_RULE = "credit-card-number";

const BUILTIN_RULES: Array<Omit<CompiledRule, "source" | "lead" | "command">> = [
  {
    id: CARD_RULE,
    // The lookarounds exclude a DECIMAL context, not just an adjacent digit. On
    // a 42k-file corpus, 231 of 250 card findings were SVG path/ellipse
    // coordinates and the rest geo fixtures: a long fraction satisfies Luhn
    // roughly one time in ten, and vector art emits thousands of them. A PAN is
    // never written immediately after a decimal point, nor immediately before
    // one followed by digits.
    re: /(?<![\d.-])(\d(?:[ -]?\d){12,18})(?![\d-])(?!\.\d)/dg,
    keywords: [],
    allowlists: [],
    post: (secret) => {
      const digits = secret.replace(/[ -]/g, "");
      return IIN.test(digits) && luhnValid(digits);
    },
  },
  // Credentials embedded in a URL / connection string: scheme://[user]:PASSWORD@host
  // (postgres, mysql, mongodb+srv, redis, amqp, https basic-auth, …). gitleaks
  // ships no generic rule for this and it is an extremely common leak. The
  // captured group is the PASSWORD; a placeholder-ish value is skipped.
  {
    id: "url-credentials",
    // The scheme is bounded and anchored on a non-scheme character: `\b` fired
    // after every `.`/`-`, making `x://a.a.a.…` quadratic (6 s on 160 KB), and
    // the scan deadline is only checked between rules.
    // The password may hold an `@` or a `:` itself: as a URL parser does, it
    // is read up to the last `@` before the host, as long as nothing that ends
    // a URL in a list, a quote or a tag stands in between. The match stops at
    // that `@`: the next URL may follow with no space (minified JSON, a list).
    // Digits before a `?` or a `#` are a port, and the `@` one of the query's;
    // so it is when the query (`?to=…`) begins before any `:`.
    re: /(?<![a-z0-9+.-])[a-z][a-z0-9+.-]{0,31}:\/\/(?![^\s:/@?#]{1,256}[?#][\w.[\]-]{1,64}=)[^\s:/@]{0,256}:(?!0{0,16}\d{1,5}[?#])((?:[^\s:/@]{3,256}|[^\s:/@]{1,256}(?=[@:][^\s:/@"'`<>,;&\\]{1,256}@))(?:[@:][^\s:/@"'`<>,;&\\]{1,256}(?=[@:])){0,8})@(?=[^\s@])/dgi,
    keywords: ["://"],
    allowlists: [],
    post: (secret) => !looksLikePlaceholder(secret),
    // The username and the scheme are only knowable from the whole match, so
    // this gate can't live in `post`. 44 of 196 URL-credential findings on the
    // corpus repeated one or the other — the canonical docker-compose and
    // tutorial string, where the password IS `postgres`, `root` or `mongodb`.
    // EQUALITY, never containment: a password that merely BEGINS with the
    // username still fires. (Spelling that counter-example out as a real URL
    // here would trip the repo's own self-scan, which reads this comment.)
    postMatch: (secret, match) => {
      const m = /^([a-z][a-z0-9+.-]*):\/\/([^\s:/@]*):/i.exec(match);
      if (!m) return true;
      const low = secret.toLowerCase();
      const scheme = m[1]!.toLowerCase().split("+")[0]!;
      return low !== m[2]!.toLowerCase() && low !== scheme;
    },
  },
  // QUOTED password / secret assignment with a BROADER value charset than
  // gitleaks' generic-api-key (which stops at `[\w.=-]`, missing `$!@#…`).
  // Quoted-only on purpose: an unquoted value can't be told apart from ordinary
  // code (`secret === undefined`, `apiKey = getKey()`), which floods false
  // positives — quoted values after a secret keyword are almost always literals.
  // Entropy-gated and placeholder-filtered. In a JSON string, a backslash stands
  // before each of the quotes; colour codes may stand around the operator (see
  // namedAnywhere).
  {
    id: "password-assignment",
    re: new RegExp(
      `(?:password|passwd|pwd|secret|access[_-]?key|api[_-]?key|auth[_-]?token)(?:\\\\{0,7}["'])?(?:\\s|${COLOUR})*(?:[:=]|:=|=>)(?:\\s|${COLOUR})*(?:"([^"\\n]{6,200})"|'([^'\\n]{6,200})'|\`([^\`\\n]{6,200})\`|\\\\{1,7}"([^"\\n]{6,200}?)\\\\{1,7}")`,
      "dgi",
    ),
    keywords: ["password", "passwd", "pwd", "secret", "key", "token"],
    entropy: 3,
    allowlists: [],
    // Whitespace disqualifies the value. gitleaks' generic-api-key stops at
    // `[\w.=-]`, so upstream never matches a spaced value at all; this rule
    // widened the charset to catch punctuation-heavy passwords, and that
    // widening is exactly what let prose in. 155 of 649 findings on the corpus
    // held a space, and every sampled one was a UI label or a sentence
    // (`"password": "Client Secret"` in Airflow's connection-form metadata).
    // The cost is a spaced passphrase, which this rule now leaves to a real
    // password manager — the same trade-off the README already states.
    post: (secret) => !/\s/.test(secret) && !looksLikePlaceholder(secret) && !looksLikeFilesystemPath(secret),
  },
  // Passwords where no `=` or `:` names them: an argument of the few programs
  // that take one on their command line, a .netrc, an XML setting (Web.config).
  {
    id: "command-line-password",
    re: /(?:\bsshpass\s+-p\s*|\b(?:mysql|mysqldump|mysqladmin|mariadb|mariadb-dump)\s(?:[^\n;|&]{0,300}?\s)?-p|\bredis-cli\s(?:[^\n;|&]{0,300}?\s)?(?:-a|--pass)\s+|\b(?:docker|podman|nerdctl|helm registry|oras|crane auth)\s+login\s(?:[^\n;|&]{0,300}?\s)?(?:-p|--password)[\s=]+)(?:"([^"\s\\]{6,256})"|'([^'\s\\]{6,256})'|([^\s"'`$<>(){}|;&\\-][^\s"'`<>|;&\\]{5,255}))/dg,
    keywords: ["sshpass", "mysql", "mariadb", "redis-cli", "login"],
    entropy: 3,
    allowlists: [],
    // A port or an address (`-p3306:3306`) holds no letter.
    post: (secret) => /[A-Za-z]/.test(secret) && !secret.startsWith("$") && !looksLikeFilesystemPath(secret),
  },
  {
    id: "netrc-password",
    re: /\bmachine\s{1,16}\S{1,253}\s{1,16}login\s{1,16}\S{1,256}\s{1,16}password\s{1,16}([^\s"'\\]{6,256})/dg,
    keywords: ["machine"],
    entropy: 3,
    allowlists: [],
    post: (secret) => !/^[$<{]/.test(secret),
  },
  {
    id: "xml-setting-secret",
    re: /<(?:add|setting|entry|property|param)\s{1,16}(?:key|name)\s{0,4}=\s{0,4}\\{0,3}["'][^"'<>\\]{0,64}(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key)\\{0,3}["']\s{1,16}value\s{0,4}=\s{0,4}\\{0,3}["']([^"'\s<>\\]{6,256})/dgi,
    keywords: ["value"],
    entropy: 3,
    allowlists: [],
    post: (secret) => !/^[$#{%]/.test(secret) && !looksLikeFilesystemPath(secret),
  },
  // Credentials a coding agent's .env commonly holds and gitleaks ships no rule
  // for (fed one by one to both engines, gitleaks 8.30 missed them all). The
  // vendor prefix carries the confidence, so no keyword context is required;
  // the length ranges absorb a format revision, the entropy gate a dummy.
  {
    id: "groq-api-key",
    re: /(?<![A-Za-z0-9_])(gsk_[A-Za-z0-9]{48,60})(?![A-Za-z0-9])/dg,
    keywords: ["gsk_"],
    entropy: 3,
    allowlists: [],
  },
  {
    id: "replicate-api-token",
    re: /(?<![A-Za-z0-9_])(r8_[A-Za-z0-9]{35,40})(?![A-Za-z0-9])/dg,
    keywords: ["r8_"],
    entropy: 3,
    allowlists: [],
  },
  {
    id: "xai-api-key",
    re: /(?<![A-Za-z0-9_-])(xai-[A-Za-z0-9]{70,100})(?![A-Za-z0-9])/dg,
    keywords: ["xai-"],
    entropy: 3,
    allowlists: [],
  },
  // What Claude Code signs in with, on a subscription: an access and a refresh
  // token. The gitleaks rules know the API keys only (`sk-ant-api03-…`).
  {
    id: "anthropic-oauth-token",
    re: /(?<![A-Za-z0-9_-])(sk-ant-o[ar]t\d{2}-[A-Za-z0-9_-]{60,140})(?![A-Za-z0-9_-])/dg,
    keywords: ["sk-ant-oat", "sk-ant-ort"],
    entropy: 3,
    allowlists: [],
  },
  {
    id: "openrouter-api-key",
    re: /(?<![A-Za-z0-9_-])(sk-or-v1-[0-9a-f]{64})(?![A-Za-z0-9])/dg,
    keywords: ["sk-or-v1-"],
    entropy: 3,
    allowlists: [],
  },
  // Anyone holding the URL can post as the webhook; the token is its last part.
  {
    id: "discord-webhook-url",
    re: /https:\/\/(?:(?:ptb|canary)\.)?discord(?:app)?\.com\/api\/(?:v\d{1,2}\/)?webhooks\/\d{17,20}\/([\w-]{60,80})(?![\w-])/dgi,
    keywords: ["discord"],
    entropy: 3,
    allowlists: [],
  },
];

// gitleaks reads files, where a token stands between quotes, spaces or line
// ends. A tool's output puts it anywhere: after an escape as JSON writes it
// (`\n<token>`: the `n` is a word character, so `\b` fails) or a colour code,
// and before a `,`, a `)`, a `<`, a `&`, a `\"`. A pattern that starts on `\b`
// and a vendor's own prefix says enough by itself: it may also start right
// after such a sequence, and end wherever the token does. Not the rules whose
// token has no such prefix (`s.` and 24 letters is any method call, 40 hex
// digits any commit), nor those that read a whole `curl` command.
const TOKEN_END = "(?:[\\x60'\"\\s;]|\\\\[nr]|$)";
const AFTER_ESCAPE = `(?<=\\\\(?:[abfnrtv]|u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2})|${COLOUR})`;
const WEAK_PREFIX = new Set(["vault-service-token", "sourcegraph-access-token", "facebook-access-token", "maxmind-license-key"]);
// (A URL's scheme too, for the password in a connection string.)
const TOKEN_START = /^(?:\\b(?!curl)|\(\?<!\[A-Za-z0-9_-?\]\)|\(\?<!\[a-z0-9\+\.-\]\))/;
function anywhere(id: string, source: string): string {
  const boundary = WEAK_PREFIX.has(id) ? undefined : TOKEN_START.exec(source)?.[0];
  if (boundary === undefined) return source;
  const open = `(?:${boundary}|${AFTER_ESCAPE})${source.slice(boundary.length)}`;
  return open.endsWith(TOKEN_END) ? `${open.slice(0, -1)}|(?![\\w+=-]))` : open;
}

// The rules that tell a value by its name take the quotes around both as a file
// has them. In a document written in a JSON string (what `aws secretsmanager
// get-secret-value` prints, an API's answer, an MCP result) each quote has a
// backslash before it, or three, or seven. In a coloured output (`jq -C`, a
// server's log) colour codes stand around the name, the operator and the value.
// In a URL's query the next parameter ends the value (`?api_key=…&page=2`, an
// access log), in XML its closing tag.
const NAME_END = "[\\s'\"]{0,3}";
const VALUE_START = "[\\x60'\"\\s=]{0,5}";
function namedAnywhere(source: string): string {
  if (!source.includes(VALUE_START) || !source.endsWith(TOKEN_END)) return source;
  return `${source.slice(0, -TOKEN_END.length)}${TOKEN_END.slice(0, -1)}|\\\\{1,7}["']|${ESC}\\[|&(?=[\\w.-]+=)|<\\/)`
    .replace(NAME_END, () => `(?:[\\s'"]|\\\\{1,7}["']|${COLOUR}){0,3}`)
    .replace(VALUE_START, () => `(?:[\\x60'"\\s=]|\\\\{1,7}["']|${COLOUR}){0,5}`);
}

// A hundred rules start on what may stand before a name (`MY_APP_` in
// `MY_APP_OKTA_TOKEN=…`), and five of them say it twice. Run as written, they
// are tried from every character of a long word, 50 ways each (2500 for the
// five): a megabyte of base64 outran a hook's budget, a 2 MB bundle took `scan`
// 20 seconds. The engine looks for the name itself, and `matchesOf` then takes
// in what stands before it: the same matches, for every rule and text.
const LEAD = "[\\w.-]{0,50}?";
const LEAD_CHAR = /[\w.-]/;
function splitLead(source: string): { source: string; lead: number } {
  if (source.startsWith(`${LEAD}(?:${LEAD}`)) return { source: `(?:${source.slice(LEAD.length * 2 + 3)}`, lead: 100 };
  if (source.startsWith(LEAD)) return { source: source.slice(LEAD.length), lead: 50 };
  return { source, lead: 0 };
}

// Two rules read a `curl` command up to its `-u` or its `-H`, over six lines at
// most. Run as written, they read those lines again from every `curl` (256 KB
// of `curl=` took 16 seconds), and the one for `-u` takes the last of a line
// only. The engine looks for the option, then for the command before it.
const COMMAND = /^\\bcurl\\b\(\?:\.\*(\??)\|\.\*\1\(\?:\[\\r\\n\]\{1,2\}\.\*\1\)\{1,5\}\)/;
function splitCommand(source: string): string | undefined {
  const whole = COMMAND.exec(source)?.[0];
  return whole === undefined ? undefined : source.slice(whole.length);
}

function compiled(source: string, flags: string): Pick<CompiledRule, "source" | "re" | "lead" | "command"> {
  const option = splitCommand(source);
  if (option !== undefined) return { source, re: new RegExp(option, flags), lead: 0, command: new RegExp("\\bcurl\\b", flags) };
  const { source: search, lead } = splitLead(source);
  return { source, re: new RegExp(search, flags), lead };
}

/** Do at most five line breaks (one or two characters each) stand in `text[from, to)`? `breaks`: where every such character is. */
function withinSixLines(breaks: readonly number[], from: number, to: number): boolean {
  let lo = 0;
  let hi = breaks.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (breaks[mid]! < from) lo = mid + 1;
    else hi = mid;
  }
  let groups = 0;
  while (lo < breaks.length && breaks[lo]! < to && groups <= 5) {
    groups++;
    lo += breaks[lo + 1] === breaks[lo]! + 1 && breaks[lo + 1]! < to ? 2 : 1;
  }
  return groups <= 5;
}

// Whether the command read from `from` has ended, outside any quote: at a `;`,
// a `|`, a `&&` or a `||` before a space or before the name of the next
// command, or at the end of a line when the next one starts on such a name. A
// backslash may or may not stand for itself (a command in a JSON string), so
// a quote is closed only when it is under both readings: in doubt the option
// is still curl's.
const NEXT_COMMAND = /[ \t]*[A-Za-z_][\w.-]{0,63}[ \t]/y;
function commandEndsAt(text: string, at: number, c: number): boolean {
  if (c === 10) {
    const before = text.charCodeAt(text.charCodeAt(at - 1) === 13 ? at - 2 : at - 1);
    // `\\`, PowerShell's `` ` `` and cmd's `^` carry the command on.
    if (before === 92 || before === 96 || before === 94) return false;
  } else if (c !== 59 && c !== 124 && !(c === 38 && text.charCodeAt(at - 1) === 38)) return false;
  else if (/\s/.test(text[at + 1] ?? "")) return text[at + 1] !== "\n" && text[at + 1] !== "\r";
  NEXT_COMMAND.lastIndex = at + 1;
  return NEXT_COMMAND.test(text);
}
function commandFrom(text: string, from: number): (to: number) => boolean {
  let at = from;
  let double = false;
  let bareDouble = false;
  let single = false;
  let ended = false;
  /** Has it ended by `to`? (Asked with a `to` that only grows: the text is read once.) */
  return (to) => {
    for (; at < to && !ended; at++) {
      const c = text.charCodeAt(at);
      if (c === 34) {
        double = !double;
        if (text.charCodeAt(at - 1) !== 92) bareDouble = !bareDouble;
      } else if (c === 39) {
        // In double quotes it is an apostrophe.
        if (!double && !bareDouble) single = !single;
      } else if (!double && !bareDouble && !single) ended = commandEndsAt(text, at, c);
    }
    return ended;
  };
}

function* optionsOf(rule: CompiledRule, command: RegExp, text: string): Generator<{ match: RegExpExecArray; index: number }> {
  let breaks: number[] | undefined;
  let last: { index: number; end: number } | undefined;
  const commands = text.matchAll(command);
  let next = commands.next();
  let ended: ((to: number) => boolean) | undefined;
  for (const match of text.matchAll(rule.re)) {
    // The last command before the option: the nearest one.
    for (; !next.done && next.value.index + next.value[0].length <= match.index; next = commands.next()) {
      last = { index: next.value.index, end: next.value.index + next.value[0].length };
      ended = undefined;
    }
    if (last === undefined) continue;
    // Past the end of that command, it is another one's (`curl …; docker run -u app:group`).
    ended ??= commandFrom(text, last.end);
    if (ended(match.index)) continue;
    breaks ??= Array.from(text.matchAll(/[\r\n]/g), (m) => m.index);
    if (withinSixLines(breaks, last.end, match.index)) yield { match: match as RegExpExecArray, index: last.index };
  }
}

/** Every match of a rule in `text`, and where it starts. */
function* matchesOf(rule: CompiledRule, text: string): Generator<{ match: RegExpExecArray; index: number }> {
  if (rule.command) {
    yield* optionsOf(rule, rule.command, text);
    return;
  }
  let from = 0;
  for (const match of text.matchAll(rule.re)) {
    let index = match.index;
    for (const first = Math.max(from, index - rule.lead); index > first && LEAD_CHAR.test(text[index - 1]!); ) index--;
    from = match.index + match[0].length;
    yield { match: match as RegExpExecArray, index };
  }
}

const COMPILED: CompiledRule[] = [
  ...RULES.map((r) => ({
    id: r.id,
    ...compiled(namedAnywhere(anywhere(r.id, r.regex.source)), r.regex.flags.includes("g") ? r.regex.flags + "d" : r.regex.flags + "dg"),
    entropy: r.entropy,
    secretGroup: r.secretGroup,
    keywords: r.keywords,
    allowlists: (r.allowlists ?? []).map(compileAllowlist),
    scope: r.scopePath ? new RegExp(r.scopePath.source, r.scopePath.flags) : undefined,
  })),
  ...BUILTIN_RULES.map((r) => ({ ...r, ...compiled(anywhere(r.id, r.re.source), r.re.flags) })),
];

/** Every keyword a rule asks for (lowercase), once each. */
export function ruleKeywords(): string[] {
  return [...new Set(COMPILED.flatMap((r) => r.keywords))];
}

/** Every rule's pattern, for development tools that need what a match looked
 *  like (scripts/rule-candidates.mjs reads the capture groups), and the engine's
 *  own search for it, which makes the same matches. The product does not call it. */
export function rulePatterns(): Array<{
  id: string;
  re: RegExp;
  secretGroup?: number;
  matches: (text: string) => Iterable<{ match: RegExpExecArray; index: number }>;
}> {
  return COMPILED.map((r) => ({ id: r.id, re: new RegExp(r.source, r.re.flags), secretGroup: r.secretGroup, matches: (text) => matchesOf(r, text) }));
}

// The rule database describes secrets, so some regex sources embed literal
// secret-shaped constants (e.g. the Bedrock key's base64 prefix) — scanning
// secretgate's own rule files or shipped bundles would flag its detection
// patterns. Pattern text ships in every copy of secretgate/gitleaks and is
// public by construction, so a candidate found verbatim inside a rule source
// (raw, or JSON-escaped as in the generated table) is never a finding. A real
// credential cannot hide behind this: it would have to BE a substring of a
// fixed public regex, i.e. not be a secret at all.
// All sources joined once by a byte no candidate contains (scanned text with a
// NUL is binary and never reaches a rule), so one search covers them all.
let RULE_SOURCE_BLOB: string | undefined;
function isRuleSourceText(secret: string): boolean {
  RULE_SOURCE_BLOB ??= COMPILED.flatMap((r) => [r.source, JSON.stringify(r.source).slice(1, -1)]).join("\u0000");
  return !secret.includes("\u0000") && RULE_SOURCE_BLOB.includes(secret);
}

// File names that ARE the finding (e.g. a .p12 bundle) — used by callers that
// scan directories; content scanning ignores them.
/** Rule-independent "this is not a real secret" checks, shared with the
 *  gitleaks hybrid pass: our own placeholders, our own detection patterns, and
 *  obvious placeholder values. */
export function isNonSecret(secret: string): boolean {
  return alreadyRedacted(secret) || isRuleSourceText(secret) || looksLikePlaceholder(secret);
}

/** What `scan` drops because of the rule and of where the value stands, for a
 *  finding another engine made at `start` in `text`. */
export function isNonSecretInContext(text: string, start: number, secret: string, ruleId: string): boolean {
  if (GITHUB_TOKEN_RULES.has(ruleId) && EIGHT_IN_A_ROW.test(secret)) return true;
  if (!NAME_TRUSTING_RULES.has(ruleId)) return false;
  return notASecretInContext(secret, assignedName(blanked(text), text.lastIndexOf("\n", start - 1) + 1, start));
}

const PATH_RULES_COMPILED = PATH_RULES.map((r) => ({ id: r.id, re: new RegExp(r.path.source, r.path.flags.replaceAll(/[gy]/g, "")) }));

export function sensitiveFileNameRule(path: string): string | undefined {
  return PATH_RULES_COMPILED.find((r) => r.re.test(path))?.id;
}

const GLOBAL_PATHS = GLOBAL_ALLOWLIST.paths.map((p) => new RegExp(p));
const GLOBAL_REGEXES = GLOBAL_ALLOWLIST.regexes.map((r) => new RegExp(r.source, r.flags));
const GLOBAL_STOPWORDS = GLOBAL_ALLOWLIST.stopwords;

function lineStarts(text: string): number[] {
  const starts = [0];
  for (let i = text.indexOf("\n"); i >= 0; i = text.indexOf("\n", i + 1)) starts.push(i + 1);
  return starts;
}

function lineAt(starts: number[], offset: number): number {
  let lo = 0;
  let hi = starts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (starts[mid]! <= offset) lo = mid;
    else hi = mid - 1;
  }
  return lo;
}

function lineText(text: string, starts: number[], line: number): string {
  const start = starts[line]!;
  const end = line + 1 < starts.length ? starts[line + 1]! - 1 : text.length;
  return text.slice(start, end);
}

// Mirrors gitleaks: allowlist REGEXES test the regexTarget-selected string
// (secret by default, or the full match / whole line), while STOPWORDS always
// test the SECRET (lowercased contains). OR — any present criterion allows;
// AND — every present criterion must hold.
function allowlistMatches(a: CompiledAllowlist, secret: string, target: string, sourcePath: string | undefined): boolean {
  const checks: boolean[] = [];
  if (a.regexes.length > 0) checks.push(a.regexes.some((re) => re.test(target)));
  if (a.stopwords.length > 0) {
    const lowerSecret = secret.toLowerCase();
    checks.push(a.stopwords.some((s) => lowerSecret.includes(s)));
  }
  if (a.paths.length > 0) checks.push(sourcePath !== undefined && a.paths.some((re) => re.test(sourcePath)));
  if (checks.length === 0) return false;
  return a.condition === "AND" ? checks.every(Boolean) : checks.some(Boolean);
}

function secretSpan(match: RegExpExecArray, secretGroup: number | undefined): [start: number, end: number] {
  const indices = match.indices!;
  if (secretGroup && secretGroup > 0 && match[secretGroup] !== undefined) {
    return indices[secretGroup]!;
  }
  for (let g = 1; g < match.length; g++) {
    if (match[g] !== undefined && match[g]!.length > 0) return indices[g]!;
  }
  return indices[0]!;
}

// ---------------------------------------------------------------- keyword gate
// A rule runs only on a text that holds one of its keywords. Asking
// `includes` for each of some 250 keywords reads a long text 250 times, and
// that was most of the time a large scan took (a session transcript). One
// pass over the text first marks which three-character sequences it holds
// (hashed into a table); a keyword with a sequence the text lacks cannot be
// in it. A keyword that passes is still confirmed with `includes`: the answer
// is always exactly `includes`'s, a hash collision costs a search, never a
// verdict. A short text is searched directly.
const GATE_MIN_TEXT = 256;
const GATE_BITS = 16;
const gateSeen = new Uint32Array(1 << GATE_BITS);
let gateGeneration = 0;
const trigram = (a: number, b: number, c: number): number =>
  (Math.imul(a, 0x9e3779b1) ^ Math.imul(b, 0x85ebca6b) ^ Math.imul(c, 0xc2b2ae35)) >>> (32 - GATE_BITS);
const keywordTrigrams = new Map<string, Uint32Array>();
function trigramsOf(keyword: string): Uint32Array {
  let out = keywordTrigrams.get(keyword);
  if (!out) {
    out = new Uint32Array(Math.max(0, keyword.length - 2));
    for (let i = 2; i < keyword.length; i++) out[i - 2] = trigram(keyword.charCodeAt(i - 2), keyword.charCodeAt(i - 1), keyword.charCodeAt(i));
    keywordTrigrams.set(keyword, out);
  }
  return out;
}

/** Does `lower` hold `keyword`? Exactly `lower.includes(keyword)`, faster over many keywords. */
export function keywordGate(lower: string): (keyword: string) => boolean {
  if (lower.length < GATE_MIN_TEXT) return (k) => lower.includes(k);
  if (++gateGeneration === 0xffffffff) {
    gateSeen.fill(0);
    gateGeneration = 1;
  }
  const generation = gateGeneration;
  let a = lower.charCodeAt(0);
  let b = lower.charCodeAt(1);
  for (let i = 2; i < lower.length; i++) {
    const c = lower.charCodeAt(i);
    gateSeen[trigram(a, b, c)] = generation;
    a = b;
    b = c;
  }
  return (k) => {
    // The table is this text's only until the next gate is built.
    if (generation === gateGeneration)
      for (const h of trigramsOf(k)) {
        if (gateSeen[h] !== generation) return false;
      }
    return lower.includes(k);
  };
}

// One pass of every rule over `text`. The path exemptions are scan's, and so
// is the deadline: an absolute `performance.now()` time both passes share,
// while the error still names the budget the caller asked for. With `merge`
// false, overlapping findings stay as the rules made them, for the decoded
// pass to map back one by one (see scan).
function scanRaw(text: string, cfg: ScanConfig, deadline: number, merge = true): Finding[] {
  if (text.length === 0) return [];

  // Everything AROUND a value is read from a copy in which each placeholder is
  // blanked: the rules' patterns and keywords, the name a value is assigned
  // to, the match and the line an allowlist looks at. A placeholder's text
  // holds the word "secret"; read as context, it turned into a
  // credential-sounding name for whatever followed, and a text got one
  // verdict before redaction and another after. Offsets are the same in both
  // copies, and the VALUE is always taken from the text itself.
  const subject = blanked(text);
  const lower = subject.toLowerCase();
  // Most texts hold no finding, and need no index of their lines.
  let index: number[] | undefined;
  const lines = (): number[] => {
    index ??= lineStarts(text);
    return index;
  };
  const pragmaLines = cfg.pragmas === false ? new Set<number>() : pragmaAllowedLines(text);
  const findings: Finding[] = [];
  const holds = keywordGate(lower);

  for (const rule of COMPILED) {
    if (isDisabledRule(rule.id, cfg.allowlist)) continue;
    // Scoped rules apply only to matching files; without a path (prompts,
    // tool output) they still run — recall over precision.
    if (rule.scope && cfg.sourcePath && !rule.scope.test(cfg.sourcePath)) continue;
    if (rule.keywords.length > 0 && !rule.keywords.some(holds)) continue;
    // Check the wall-clock budget before each rule that runs (a single rule
    // stays linear; the aggregate over all rules is the cost we bound).
    if (performance.now() > deadline) throw new ScanBudgetError(cfg.deadlineMs!);

    rule.re.lastIndex = 0;
    for (const { match, index } of matchesOf(rule, subject)) {
      const [start, end] = secretSpan(match, rule.secretGroup);
      const secret = text.slice(start, end);
      const matchEnd = match.index + match[0].length;
      const fullMatch = text.slice(index, matchEnd);
      // The match as a gate may read it: blanked context around the real value.
      const matchContext = subject === text ? fullMatch : subject.slice(index, start) + secret + subject.slice(end, matchEnd);
      if (secret.length === 0) continue;
      if (alreadyRedacted(secret)) continue; // our own marker
      // Every gate below must pass, so the cheap, rule-specific ones (Luhn,
      // IIN, the URL username) run before the ones that search shared tables.
      if (rule.post && !rule.post(secret)) continue;
      if (rule.postMatch && !rule.postMatch(secret, matchContext)) continue;
      if (isRuleSourceText(secret)) continue; // our own detection patterns
      // PLACEHOLDER_WORDS encodes "this string is not a real secret", so it
      // holds no matter which rule matched. It used to be consulted only by
      // password-assignment's `post`, which left every vendor rule to rediscover
      // it: `password = "changeme"` was skipped by password-assignment and then
      // flagged by hashicorp-tf-password — the single most canonical placeholder
      // in existence, redacted out of the user's own file.
      if (looksLikePlaceholder(secret)) continue;
      if (GITHUB_TOKEN_RULES.has(rule.id) && EIGHT_IN_A_ROW.test(secret)) continue;

      const entropy = shannonEntropy(secret);
      if (rule.entropy !== undefined && entropy <= rule.entropy) continue;

      const starts = lines();
      const line = lineAt(starts, start);
      if (pragmaLines.has(line)) continue;
      if (rule.id === CARD_RULE && namedIdentifier(secret, assignedName(subject, starts[line]!, start))) continue;
      if (NAME_TRUSTING_RULES.has(rule.id) && notASecretInContext(secret, assignedName(subject, starts[line]!, start))) continue;

      let allowed = false;
      for (const a of rule.allowlists) {
        const target = a.regexTarget === "match" ? matchContext : a.regexTarget === "line" ? lineText(subject, starts, line) : secret;
        if (allowlistMatches(a, secret, target, cfg.sourcePath)) {
          allowed = true;
          break;
        }
      }
      if (allowed) continue;
      if (GLOBAL_REGEXES.length > 0 && GLOBAL_REGEXES.some((re) => re.test(secret))) continue;
      if (GLOBAL_STOPWORDS.length > 0 && GLOBAL_STOPWORDS.some((s) => secret.toLowerCase().includes(s))) continue;
      if (isAllowedValue(secret, cfg.allowlist)) continue;

      findings.push({ ruleId: rule.id, match: fullMatch, secret, start, end, entropy, line });
    }
  }

  const kept = merge ? dedupe(findings, text) : findings;
  if (isDisabledRule(AWS_SECRET_RULE, cfg.allowlist)) return kept;
  return withAwsSecretKeys(kept, text, lines, pragmaLines, cfg);
}

// ---------------------------------------------------------------- the AWS pair
// An AWS access key id comes with a secret access key, and where the two are
// written as a pair nothing names the second: a credentials CSV row is `<key
// id>,<secret key>`, an S3 URL or a tool's config `<key id>:<secret key>`.
// The key id is the evidence. After an `aws-access-token` finding, a `,` or a
// `:`, exactly the 40 base64 characters of a secret access key are one.
//
// Deliberately no wider than that. A general "what follows a credential is a
// credential" rule took commit ids, file names, build numbers and
// `name=value` pairs for secrets, and in the output of a failed call each of
// them ended the session. A placeholder is no evidence either: the pair is
// found in the pass that finds the key id, or not at all.
const AWS_SECRET_RULE = "aws-secret-access-key";
const AWS_KEY_ID_RULE = "aws-access-token";
const AWS_SECRET_AFTER_ID = /["'`]?[ \t]{0,3}[:,][ \t]{0,3}["'`]?([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])/y;
const AWS_SECRET_ENTROPY = 3.5;

function withAwsSecretKeys(findings: Finding[], text: string, lines: () => number[], pragmaLines: Set<number>, cfg: ScanConfig): Finding[] {
  const paired: Finding[] = [];
  for (const id of findings) {
    if (id.ruleId !== AWS_KEY_ID_RULE) continue;
    AWS_SECRET_AFTER_ID.lastIndex = id.end;
    const m = AWS_SECRET_AFTER_ID.exec(text);
    if (!m) continue;
    const secret = m[1]!;
    const start = m.index + m[0].length - secret.length;
    const end = start + secret.length;
    if (findings.some((f) => f.start < end && start < f.end)) continue;
    // A hex digest fits the alphabet; a secret key drawn from 64 characters does not stay within 16.
    if (/^[0-9A-Fa-f]+$/.test(secret)) continue;
    const entropy = shannonEntropy(secret);
    if (entropy <= AWS_SECRET_ENTROPY) continue;
    const line = lineAt(lines(), start);
    if (pragmaLines.has(line) || isAllowedValue(secret, cfg.allowlist)) continue;
    paired.push({ ruleId: AWS_SECRET_RULE, match: text.slice(id.start, end), secret, start, end, entropy, line });
  }
  return paired.length === 0 ? findings : [...findings, ...paired].sort((a, b) => a.start - b.start);
}

// When two findings' secret spans overlap, one finding is kept and it must
// cover everything either rule flagged: what a dropped finding saw and the
// kept one does not would reach the model unredacted.
//   - One span inside the other: the more specific rule names the secret (a
//     vendor rule beats password-assignment, which beats generic-api-key, then
//     the longer secret wins) — unless the wider one holds a letter or a digit
//     or any symbol outside it beyond a separator or two. `api_key = "<key
//     id>:<secret key>"` is one flagged value, and the vendor rule sees only
//     the key id. The dot the generic rule takes with a token does not make
//     a wider secret.
//   - Neither inside the other: one finding over both spans.
const specificity = (ruleId: string): number => (ruleId === "generic-api-key" ? 0 : ruleId === "password-assignment" ? 1 : 2);
// Findings are visited by start (longest first), so the kept spans stay sorted
// and disjoint: only the last one kept can reach the next finding.
function dedupe(findings: Finding[], text: string): Finding[] {
  const sorted = [...findings].sort((a, b) => a.start - b.start || b.end - a.end);
  const kept: Finding[] = [];
  for (const f of sorted) {
    const other = kept[kept.length - 1];
    if (other === undefined || f.start >= other.end) {
      kept.push(f);
      continue;
    }
    const preferF = specificity(f.ruleId) > specificity(other.ruleId);
    if (f.end <= other.end) {
      // `f` lies inside `other`.
      const around = text.slice(other.start, f.start) + text.slice(f.end, other.end);
      if (preferF && !hasMaterial(around)) kept[kept.length - 1] = f;
      continue;
    }
    const named = preferF ? f : other;
    const secret = text.slice(other.start, f.end);
    const merged: Finding = { ...named, match: secret, secret, start: other.start, end: f.end, entropy: shannonEntropy(secret), line: other.line };
    // Wider than the encoded string, the span is no longer one as written.
    delete merged.encoding;
    kept[kept.length - 1] = merged;
  }
  return kept;
}

// ---------------------------------------------------------------- encoded secrets
// A secret is often handed over encoded: a base64'd .env or kubeconfig, a hex
// dump, a token percent-encoded in a URL. No rule matches it as written, so
// scan reads the text twice:
//   1. every rule over the text as it is;
//   2. every rule, once, over a synthetic text: each line holding a run that
//      decodes, with the run replaced by what it decodes to. A finding there
//      counts only if it lies inside a decoded value, and it is reported on
//      the ENCODED string as written: that whole string is redacted (half of a
//      base64 run hides nothing) and restored as it was.
// The rules read the decoded value in its own line, so `password="<base64>"`
// is still an assignment; pragmas, disabled rules, path scopes and the user's
// allowlists apply as to any finding (the hash of the encoded string, or of
// the secret found once it is decoded, allows it).
//
// A decoded value is never longer than its encoding and only lines holding one
// are kept, so the synthetic text is at most the size of the original: one
// extra rule pass at worst, under the same deadline. There is no cap on how
// many runs are decoded, on purpose. A cap that throws fails closed on
// ordinary files (a page of percent-encoded links, a bundle); a cap that stops
// decoding quietly lets an attacker put that many decoys before the real
// secret. The wall-clock deadline is the one bound, as it is for the rules.
//
// One layer, one encoding per run (percent, else hex, else base64): a run that
// decodes to binary, to control characters or to fewer than 8 characters is
// left as it is. An encoding inside another, base64 wrapped over several lines
// and a secret split between encoded and plain text are not reconstructed.

// Character classes of an encoded run, by char code: 1 a letter or a digit,
// 2 `+` or `/` (base64), 3 `-` or `_` (base64url), 0 none.
const RUN_CLASS = new Uint8Array(128);
// The value of a base64 character (either alphabet) and of a hex digit, -1 for none.
const SEXTET = new Int8Array(128).fill(-1);
const NIBBLE = new Int8Array(128).fill(-1);
{
  const b64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
  for (let i = 0; i < 62; i++) {
    RUN_CLASS[b64.charCodeAt(i)] = 1;
    SEXTET[b64.charCodeAt(i)] = i;
  }
  for (const [c, cls, v] of [
    ["+", 2, 62],
    ["/", 2, 63],
    ["-", 3, 62],
    ["_", 3, 63],
  ] as const) {
    RUN_CLASS[c.charCodeAt(0)] = cls;
    SEXTET[c.charCodeAt(0)] = v;
  }
  for (let i = 0; i < 16; i++) {
    NIBBLE["0123456789abcdef".charCodeAt(i)] = i;
    NIBBLE["0123456789ABCDEF".charCodeAt(i)] = i;
  }
}
const UTF8 = new TextDecoder("utf-8", { fatal: true });

// What text never holds: C0 controls but tab and line breaks, DEL, the C1 range.
const isControl = (c: number): boolean => (c < 0x20 ? c !== 0x09 && c !== 0x0a && c !== 0x0d : c >= 0x7f && c <= 0x9f);

// One byte of a UTF-8 stream, given how many continuation bytes are still
// owed: how many are owed after it, or -1 if no text has it here. A necessary
// check only (the decoder settles overlong forms and surrogates), and enough
// to turn down a run that is no encoding at all within its first few bytes,
// before anything is allocated for it. Every identifier of twelve letters is
// a base64 run, and a bundle holds thousands.
function utf8Step(b: number, owed: number): number {
  if (owed > 0) return b >= 0x80 && b <= 0xbf ? owed - 1 : -1;
  if (b < 0x80) return isControl(b) ? -1 : 0;
  return b >= 0xc2 && b <= 0xdf ? 1 : b >= 0xe0 && b <= 0xef ? 2 : b >= 0xf0 && b <= 0xf4 ? 3 : -1;
}

function hexIsText(text: string, start: number, end: number): boolean {
  let owed = 0;
  for (let i = start; i < end; i += 2) {
    owed = utf8Step((NIBBLE[text.charCodeAt(i)]! << 4) | NIBBLE[text.charCodeAt(i + 1)]!, owed);
    if (owed < 0) return false;
  }
  return owed === 0;
}

function base64IsText(text: string, start: number, end: number): boolean {
  let owed = 0;
  let acc = 0;
  let bits = 0;
  for (let i = start; i < end; i++) {
    acc = ((acc << 6) | SEXTET[text.charCodeAt(i)]!) & 0x3fff;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      owed = utf8Step((acc >> bits) & 0xff, owed);
      if (owed < 0) return false;
    }
  }
  return owed === 0;
}

// What the scan of a run found in it (see scan).
const HAS_ESCAPE = 1;
const NOT_HEX = 2;
const BASE64_ONLY = 4; // `+` or `/`
const BASE64URL_ONLY = 8; // `-` or `_`

/** What `text[start, end)` decodes to as text, and how, if it does. `pad`
 *  counts the `=` it ends with. */
function decodeRun(text: string, start: number, end: number, pad: number, seen: number): { value: string; encoding: Encoding } | undefined {
  const length = end - start;
  let value: string;
  let encoding: Encoding;
  if (seen & HAS_ESCAPE) {
    const raw = text.slice(start, end);
    try {
      value = decodeURIComponent(raw);
    } catch {
      return undefined; // not UTF-8
    }
    if (value === raw) return undefined;
    encoding = "percent";
  } else {
    if (!(seen & NOT_HEX) && pad === 0 && length >= 16 && length % 2 === 0) {
      if (!hexIsText(text, start, end)) return undefined;
      encoding = "hex";
    } else {
      // Padding only completes a group of four.
      if (length < 12 || (pad > 0 && length % 4 !== 0)) return undefined;
      if (seen & BASE64_ONLY && seen & BASE64URL_ONLY) return undefined; // two alphabets mixed
      // Canonical only: one character over a group of four is no base64, and
      // an encoder leaves the bits past the last byte at zero. Decoders accept
      // either, which would take twice as many runs for base64.
      const body = end - pad;
      const rem = (body - start) % 4;
      if (rem === 1 || (rem > 1 && (SEXTET[text.charCodeAt(body - 1)]! & (rem === 2 ? 0x0f : 0x03)) !== 0)) return undefined;
      if (!base64IsText(text, start, body)) return undefined;
      encoding = seen & BASE64URL_ONLY ? "base64url" : "base64";
    }
    try {
      // Checked as UTF-8 already, but for the forms only a decoder knows.
      value = UTF8.decode(Buffer.from(text.slice(start, end - pad), encoding));
    } catch {
      return undefined;
    }
  }
  if (value.length < 8) return undefined;
  for (let i = 0; i < value.length; i++) if (isControl(value.charCodeAt(i))) return undefined;
  return { value, encoding };
}

// The `n` of a `\n` written as an escape, the `32m` of a colour code and the
// `0x` of a number are letters and digits too: the run they stand before begins
// after them. Where that is in `text[start, end)`, or `end` for none.
const COLOUR_OPEN = new RegExp(`${ESC}\\[[\\d;]{0,20}$`);
const ESCAPE_TAIL = /(?:[abfnrtv]|u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2})/y;
const COLOUR_TAIL = /\d{0,20}[A-Za-z]/y;
function pastEscape(text: string, start: number, end: number): number {
  const before = text[start - 1];
  let tail: RegExp | undefined;
  if (before === "\\") tail = ESCAPE_TAIL;
  else if ((before === "[" || before === ";") && COLOUR_OPEN.test(text.slice(Math.max(0, start - 32), start))) tail = COLOUR_TAIL;
  if (tail) {
    tail.lastIndex = start;
    const m = tail.exec(text);
    return m ? Math.min(start + m[0].length, end) : end;
  }
  return /^0[xX]/.test(text.slice(start, start + 2)) ? start + 2 : end;
}

interface DecodedRun {
  /** the decoded value's span in the synthetic text */
  from: number;
  to: number;
  /** the encoded run's span and line in the original text */
  start: number;
  end: number;
  line: number;
  encoding: Encoding;
}

export function scan(text: string, cfg: ScanConfig = {}): Finding[] {
  if (text.length === 0) return [];
  if (cfg.sourcePath && (GLOBAL_PATHS.some((re) => re.test(cfg.sourcePath!)) || isAllowedPath(cfg.sourcePath, cfg.allowlist))) return [];
  const deadline = cfg.deadlineMs !== undefined ? performance.now() + cfg.deadlineMs : Number.POSITIVE_INFINITY;
  const plain = scanRaw(text, cfg, deadline);

  // The synthetic text, line by line: what each line holding a decoded run
  // reads once its runs are decoded, the lines joined by "\n".
  const runs: DecodedRun[] = [];
  const pieces: string[] = [];
  let length = 0;
  const push = (piece: string): void => {
    pieces.push(piece);
    length += piece.length;
  };
  const lineEndFrom = (from: number): number => {
    const nl = text.indexOf("\n", from);
    return nl === -1 ? text.length : nl;
  };
  let line = 0;
  let lineStart = 0;
  let lineEnd = lineEndFrom(0);
  let open = false; // whether the current line is being copied
  let copied = 0; // up to where it is
  let marked: boolean | undefined;
  const isEscape = (i: number): boolean => text.charCodeAt(i) === 37 && NIBBLE[text.charCodeAt(i + 1)]! >= 0 && NIBBLE[text.charCodeAt(i + 2)]! >= 0;
  let runsSeen = 0;
  for (let i = 0; i < text.length; ) {
    // A run: letters, digits, `+/-_` and `%XX` escapes, then at most two `=`
    // of padding. By hand rather than by a regex: it visits every character
    // once and allocates nothing for a run that cannot decode, which is what
    // keeps this close to free on text that holds no encoding.
    const start = i;
    let units = 0;
    let seen = 0;
    for (;;) {
      const c = text.charCodeAt(i);
      const cls = c < 128 ? RUN_CLASS[c]! : 0;
      if (cls !== 0) {
        if (NIBBLE[c]! < 0) seen |= NOT_HEX;
        if (cls === 2) seen |= BASE64_ONLY;
        else if (cls === 3) seen |= BASE64URL_ONLY;
        i++;
      } else if (c === 37 && isEscape(i)) {
        seen |= HAS_ESCAPE;
        i += 3;
      } else break;
      units++;
    }
    if (units === 0) {
      i++;
      continue;
    }
    let pad = 0;
    while (pad < 2 && text.charCodeAt(i) === 61) {
      pad++;
      i++;
    }
    // Eight units at least: nothing shorter decodes to the eight characters a
    // value needs.
    if (units < 8) continue;
    if ((++runsSeen & 0xff) === 0 && performance.now() > deadline) throw new ScanBudgetError(cfg.deadlineMs!);
    if ((marked ??= text.includes("SECRETGATE_")) && alreadyRedacted(text.slice(start, i))) continue;
    const decoded = decodeRun(text, start, i, pad, seen);
    if (decoded === undefined) {
      // Not from its first character: from what follows an escape, if it starts on one.
      i = pastEscape(text, start, i);
      continue;
    }
    if (isAllowedValue(text.slice(start, i), cfg.allowlist)) continue;
    const end = i;
    if (start > lineEnd) {
      if (open) push(text.slice(copied, lineEnd));
      open = false;
      do {
        lineStart = lineEnd + 1;
        lineEnd = lineEndFrom(lineStart);
        line++;
      } while (start > lineEnd);
    }
    if (!open) {
      if (length > 0) push("\n");
      open = true;
      copied = lineStart;
    }
    push(text.slice(copied, start));
    runs.push({ from: length, to: length + decoded.value.length, start, end, line, encoding: decoded.encoding });
    push(decoded.value);
    copied = end;
  }
  if (runs.length === 0) return plain;
  if (open) push(text.slice(copied, lineEnd));

  // Pragmas are read from the original lines below, not from decoded text.
  // Unmerged, each finding is kept or dropped on its own span: merged with one
  // that reaches into the plain text, a finding inside a decoded value would
  // be lost with it.
  const decodedFindings = scanRaw(pieces.join(""), { ...cfg, pragmas: false }, deadline, false);
  const best: Array<Finding | undefined> = new Array(runs.length);
  for (const f of decodedFindings) {
    // The last run whose value starts at or before the finding.
    let lo = 0;
    let hi = runs.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (runs[mid]!.from <= f.start) lo = mid;
      else hi = mid - 1;
    }
    const r = runs[lo]!;
    if (f.start < r.from || f.end > r.to) continue; // in the plain text: pass 1's
    // One finding per run, named as dedupe would name it.
    const prev = best[lo];
    const rank = prev === undefined ? 1 : specificity(f.ruleId) - specificity(prev.ruleId) || f.end - f.start - (prev.end - prev.start);
    if (rank > 0) best[lo] = f;
  }

  let pragmaLines: Set<number> | undefined;
  const mapped: Finding[] = [];
  let p = 0; // plain findings are sorted and disjoint
  for (let i = 0; i < runs.length; i++) {
    const f = best[i];
    if (f === undefined) continue;
    const r = runs[i]!;
    if (cfg.pragmas !== false && (pragmaLines ??= pragmaAllowedLines(text)).has(r.line)) continue;
    // Already redacted whole by a plain finding: that one is kept.
    while (p < plain.length && plain[p]!.end <= r.start) p++;
    if (p < plain.length && plain[p]!.start <= r.start && r.end <= plain[p]!.end) continue;
    const original = text.slice(r.start, r.end);
    mapped.push({ ruleId: f.ruleId, match: original, secret: original, start: r.start, end: r.end, entropy: f.entropy, line: r.line, encoding: r.encoding });
  }
  return mapped.length === 0 ? plain : dedupe([...plain, ...mapped], text);
}
