import { accessSync, chmodSync, constants, copyFileSync, existsSync, mkdirSync, readFileSync, realpathSync, renameSync, rmSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { covers, repositoryRoot } from "./paths.js";
import { basename, delimiter, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { defaultVaultHome } from "./vault/vault.js";

// How this CLI is running, and so how it must invoke itself (hooks, self-tests):
//   binary — a `bun build --compile` executable (Homebrew). Its modules live in
//            Bun's in-memory filesystem (/$bunfs/root/…) and process.execPath IS
//            the program; no Node needed.
//   bundle — scripts/secretgate.mjs run by Node (the skill install).
//   dev    — the TypeScript sources (tests, a checkout).
export type SelfForm = "binary" | "bundle" | "dev";

export interface SelfContext {
  /** this module's file path (fileURLToPath(import.meta.url)) */
  modulePath: string;
  /** process.execPath — the compiled binary itself in binary form */
  execPath: string;
  /** the secretgate home (~/.secretgate or $SECRETGATE_HOME) */
  home: string;
}

export interface Invocation {
  file: string;
  args: string[];
}

export function currentContext(): SelfContext {
  const modulePath = fileURLToPath(import.meta.url);
  return { modulePath, execPath: process.execPath, home: defaultVaultHome() };
}

// Where package managers keep a version-independent link to node. PATH can
// hold other entries that lead to the same binary — fnm's per-shell
// `fnm_multishells/<pid>/bin`, gone when that shell exits — so only these count.
const STABLE_BIN_DIRS = ["/opt/homebrew/bin", "/usr/local/bin", "/home/linuxbrew/.linuxbrew/bin", "/opt/local/bin", "/usr/bin", "/snap/bin"];

/**
 * The spelling of the running node that survives its upgrades. Homebrew
 * reports the versioned Cellar path, which `brew upgrade node` deletes — a
 * hook wired to it would exit 127 (fail open) after the next upgrade, while
 * /opt/homebrew/bin/node stays. A stable directory on PATH that leads to the
 * same binary wins; otherwise the binary itself.
 */
export function stableRuntime(execPath: string, pathEnv = process.env.PATH ?? "", stableDirs = STABLE_BIN_DIRS): string {
  let real: string;
  try {
    real = realpathSync(execPath);
  } catch {
    return execPath;
  }
  const stable = new Set(stableDirs);
  for (const dir of pathEnv.split(delimiter)) {
    if (!stable.has(dir)) continue;
    for (const name of [basename(execPath), "node", "bun"]) {
      const candidate = join(dir, name);
      try {
        if (trustedExecutable(candidate) === real) return candidate;
      } catch {
        // not there
      }
    }
  }
  return execPath;
}

// Can the project around the current directory (its repository, or that
// directory) have put this path there? An absolute path that lies outside it,
// lexically and once resolved, cannot. Run from the home directory there is no
// project to exclude: the user's own `~/.local/bin` is theirs.
function outsideProject(): (p: string) => boolean {
  const project = repositoryRoot(process.cwd()) ?? process.cwd();
  const lexicalProject = (p: string) => {
    const rel = relative(resolve(project), resolve(p));
    return rel === "" || (!rel.startsWith(".." + sep) && rel !== ".." && !isAbsolute(rel));
  };
  return (p: string) => isAbsolute(p) && (covers(project, homedir()) || (!lexicalProject(p) && !covers(project, p)));
}

const PACKAGE_BIN = /[\\/]node_modules[\\/]\.bin(?:[\\/]|$)/;

export function trustedExecutable(file: string): string | undefined {
  const outside = outsideProject();
  const trusted = (p: string) => !PACKAGE_BIN.test(p) && outside(p);
  if (!trusted(file)) return undefined;
  try {
    const real = realpathSync(file);
    if (!trusted(realpathSync(dirname(file))) || !trusted(real)) return undefined;
    accessSync(real, constants.X_OK);
    return statSync(real).isFile() ? real : undefined;
  } catch {
    return undefined;
  }
}

/**
 * The version of the npm package `pkg` that `file` (a program on PATH) belongs
 * to, read from that package's package.json: the program itself is never run.
 * `file` is followed to its real path (npm links `<prefix>/node_modules/.bin/x`
 * and `<prefix>/bin/x` into the package), and the nearest package.json above
 * it decides: it must name `pkg`, or the answer is undefined.
 *
 * This is how a `node_modules/.bin` entry gets a version at all
 * (trustedExecutable refuses to run one), and it is read only when the entry,
 * its directory, the program and the package.json all lie outside the project
 * (see outsideProject). A `node_modules/.bin` INSIDE the project stays
 * skipped: a repository can ship both the link and a package.json that claims
 * any version. A forged recent one would have `init` write settings that an
 * older Claude Code drops whole; a forged old one would drop a check. Reading
 * the file runs nothing, so a local prefix outside the project (`npm install
 * --prefix ~/tools …`) is as trustworthy as a global install.
 */
export function trustedPackageVersion(file: string, pkg: string): string | undefined {
  const outside = outsideProject();
  if (!outside(file)) return undefined;
  try {
    const real = realpathSync(file);
    if (!outside(realpathSync(dirname(file))) || !outside(real) || !statSync(real).isFile()) return undefined;
    for (let dir = dirname(real); ; dir = dirname(dir)) {
      const manifest = join(dir, "package.json");
      if (existsSync(manifest)) {
        if (!outside(manifest)) return undefined;
        const meta = JSON.parse(readFileSync(manifest, "utf8")) as { name?: unknown; version?: unknown };
        return meta?.name === pkg && typeof meta.version === "string" ? meta.version : undefined;
      }
      if (dirname(dir) === dir) return undefined;
    }
  } catch {
    return undefined;
  }
}

export function findTrustedExecutable(name: string): string | undefined {
  for (const dir of (process.env.PATH ?? "").split(delimiter)) {
    if (!isAbsolute(dir)) continue;
    const found = trustedExecutable(join(dir, name));
    if (found) return found;
  }
  return undefined;
}

/** Validate both spellings before persisting a runtime. */
export function trustedRuntime(file: string): string | undefined {
  const real = trustedExecutable(file);
  if (!real) return undefined;
  const stable = stableRuntime(file);
  return trustedExecutable(stable) === real ? stable : real;
}

export function findBun(): string | undefined {
  const found = findTrustedExecutable(process.platform === "win32" ? "bun.exe" : "bun");
  return found && trustedRuntime(found);
}

export function selfForm(modulePath: string): SelfForm {
  if (modulePath.startsWith("/$bunfs/") || /^[A-Za-z]:[\\/]~BUN[\\/]/.test(modulePath)) return "binary";
  return modulePath.endsWith(".mjs") ? "bundle" : "dev";
}

export function pinnedBinaryPath(home: string): string {
  return join(home, "bin", "secretgate");
}

export function pinnedBundlePath(home: string): string {
  return join(home, "bin", "secretgate.mjs");
}

// The program the hooks run, as a shell command prefix (`… hook <agent> <event>`
// is appended). The binary needs no runtime in front of it; the bundle names
// the node that installed it by its absolute path — an agent started from a
// GUI may not have nvm's `node` on its PATH, and a hook that exits 127 fails
// open.
export function commandLine(inv: Invocation): string {
  return [inv.file === "node" ? "node" : `"${inv.file}"`, ...inv.args.map((a) => `"${a}"`)].join(" ");
}

// How to run THIS form of the CLI as a child process — the pinned copy when it
// exists (that is what the hooks run), else the running program itself.
export function selfInvocation(ctx: SelfContext = currentContext()): Invocation {
  const form = selfForm(ctx.modulePath);
  const pinned = form === "binary" ? pinnedBinaryPath(ctx.home) : form === "bundle" ? pinnedBundlePath(ctx.home) : undefined;
  if (pinned && existsSync(pinned)) return form === "binary" ? { file: pinned, args: [] } : { file: ctx.execPath, args: [pinned] };
  const invocation = runningInvocation(ctx);
  if (form === "dev") {
    const runtime = trustedRuntime(invocation.file);
    if (!runtime) throw new Error("untrusted runtime; run secretgate with a trusted runtime outside the project");
    invocation.file = runtime;
  }
  return invocation;
}

// The running program itself, whatever is pinned. For checks that need this
// version's commands: the pinned copy can be older when `init` did not re-pin
// it (`init --opencode` wires no hook). Use the actual process executable,
// not a PATH-discovered or persisted runtime; it is already executing.
export function runningInvocation(ctx: SelfContext = currentContext()): Invocation {
  const form = selfForm(ctx.modulePath);
  if (form === "binary") return { file: ctx.execPath, args: [] };
  if (form === "bundle") return { file: ctx.execPath, args: [ctx.modulePath] };
  return { file: ctx.execPath, args: [join(dirname(ctx.modulePath), "main.ts")] };
}

/** How to run this program as a child process (the verifier's job, the
 *  background history scrubber): the running program itself. From the
 *  TypeScript sources (tests, a checkout), the checkout's built bundle
 *  (scripts/secretgate.mjs, what CI builds before the tests and every
 *  supported Node runs, as the e2e tests do); without one, the sources
 *  themselves, which needs a Node that transforms types (22.18 to 25). */
export function childInvocation(ctx: SelfContext = currentContext()): Invocation {
  if (selfForm(ctx.modulePath) !== "dev") return runningInvocation(ctx);
  const src = dirname(ctx.modulePath);
  const bundle = join(src, "..", "scripts", "secretgate.mjs");
  if (existsSync(bundle)) return { file: process.execPath, args: [bundle] };
  return {
    file: process.execPath,
    args: [
      "--experimental-transform-types",
      "--no-warnings",
      "--import",
      pathToFileURL(join(src, "..", "scripts", "ts-resolve.mjs")).href,
      join(src, "main.ts"),
    ],
  };
}

function samePath(a: string, b: string): boolean {
  try {
    return realpathSync(a) === realpathSync(b);
  } catch {
    return false;
  }
}

// Replace `target` atomically: a hook may be executing the old copy right now,
// and truncating a file in place under it crashes that hook (fail-open) — or,
// for a signed macOS binary, gets the process killed.
function atomicCopy(source: string, target: string): void {
  const tmp = `${target}.${process.pid}.tmp`;
  try {
    copyFileSync(source, tmp);
    chmodSync(tmp, 0o755);
    renameSync(tmp, target);
  } catch (err) {
    rmSync(tmp, { force: true });
    throw err;
  }
}

// The hook command must keep working after npx caches are evicted, packages
// update, or `brew cleanup` deletes the Cellar version that ran `init` — so pin
// a copy of the running program under the secretgate home and reference that
// absolute path. Re-running `init` after an update refreshes the copy.
export function pinSelf(ctx: SelfContext = currentContext()): Invocation {
  const form = selfForm(ctx.modulePath);
  if (form === "dev") return selfInvocation(ctx);
  const runtime = form === "bundle" ? trustedRuntime(ctx.execPath) : ctx.execPath;
  if (!runtime) throw new Error("untrusted runtime; install secretgate with a trusted runtime outside the project");
  const [source, target] = form === "binary" ? [ctx.execPath, pinnedBinaryPath(ctx.home)] : [ctx.modulePath, pinnedBundlePath(ctx.home)];
  mkdirSync(dirname(target), { recursive: true, mode: 0o700 });
  if (!samePath(source, target)) atomicCopy(source, target);
  return form === "binary" ? { file: target, args: [] } : { file: runtime, args: [target] };
}

const JS_RUNTIME = /^(?:node|nodejs|bun)(?:\.exe)?$/;

// The words of a wired hook command before `hook <agent> <event>`, quotes removed.
function commandWords(command: string): string[] {
  return [...command.matchAll(/"([^"]*)"|(\S+)/g)].map((m) => m[1] ?? m[2]!);
}

// The program a wired hook command runs: the pinned binary, or the script a
// JS runtime runs (`node x.mjs hook …`, `"/abs/node" "x.mjs" hook …`).
export function hookProgram(command: string): string | undefined {
  const words = commandWords(command);
  const first = words[0] && JS_RUNTIME.test(basename(words[0])) ? words[1] : words[0];
  return first && first !== "hook" ? first : undefined;
}

/** The JS runtime a wired hook command starts (`node`, `/abs/node`), if any. */
export function hookRuntime(command: string): string | undefined {
  const first = commandWords(command)[0];
  return first && JS_RUNTIME.test(basename(first)) ? first : undefined;
}
