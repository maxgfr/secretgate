import { basename } from "node:path";
import { analyzeShell } from "../shell-paths.js";

// Codex answers a shell call that outlasts its yield time (10 s by default)
// with what the command has printed so far, through no hook. The hook that
// runs before the call is not told the yield time, so what a command is says
// whether it is made to go on: a server, a watcher, a followed log. A build
// or a test run that turns out slow is not told from its name.

const SERVES = /^(?:dev|develop|start|serve|server|s|watch|preview|runserver|listen|http\.server)(?::[\w:.-]+)?$/;
const FOLLOWS = /^(?:-[A-Za-z]*[fF][A-Za-z]*|--follow(?:=.*)?)$/;
const ALWAYS = new Set(
  "watch nodemon uvicorn gunicorn hypercorn daphne ngrok cloudflared air overmind foreman http-server live-server webpack-dev-server json-server".split(" "),
);
const RUNNERS = new Set(
  "npm pnpm yarn bun deno make just task rake turbo nx next nuxt nuxi astro remix gatsby ng vue-cli-service wrangler vercel netlify expo flask rails php python python3 hugo jekyll cargo dotnet mix stripe firebase supabase storybook".split(
    " ",
  ),
);
/** What stands between a runner and the script or subcommand it runs. */
const BETWEEN = new Set(["run", "run-script", "artisan", "manage.py", "./manage.py", "emulators"]);
/** Options whose value is the next word (`pnpm --filter web dev`): that word is no script's name. */
const VALUED = new Map<string, RegExp>([
  ["npm", /^(?:-w|--workspace|-C|--prefix|--userconfig|--globalconfig|--cache|--registry|--script-shell|--loglevel)$/],
  ["pnpm", /^(?:-F|--filter|--filter-prod|-C|--dir|--workspace-concurrency|--reporter|--loglevel|--store-dir|--registry)$/],
  ["yarn", /^(?:--cwd|--mutex|--registry|--cache-folder|--modules-folder|--use-yarnrc)$/],
  ["bun", /^(?:-F|--filter|--cwd|-c|--config|--env-file|-r|--preload)$/],
]);
/** What runs the command after it (its options and assignments first). */
const LAUNCHERS = new Set(["npx", "bunx", "pnpx", "env", "nohup", "time", "exec", "command", "sudo"]);
/** What prints or searches its words: a `--watch` among them is text. */
const TAKES_TEXT = /^(?:echo|printf|cat|git|rg|ag|ack|sed|awk|[ef]?grep)$/;
const ASSIGNMENT = /^[A-Za-z_]\w*=/;

/** The words of a program's arguments that are neither options nor their values. */
function plainWords(program: string, args: readonly string[]): string[] {
  const valued = VALUED.get(program);
  const out: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const word = args[i]!;
    // `yarn workspace web dev`: a package's name, too.
    if (valued?.test(word) || (program === "yarn" && word === "workspace")) i++;
    else if (!word.startsWith("-")) out.push(word);
  }
  return out;
}

function goesOn(line: readonly string[]): boolean {
  const argv = line.slice(line.findIndex((w) => !ASSIGNMENT.test(w)));
  const program = basename(argv[0] ?? "");
  const args = argv.slice(1);
  const words = plainWords(program, args);
  if (LAUNCHERS.has(program)) {
    const at = args.findIndex((a) => !a.startsWith("-"));
    return at >= 0 && goesOn(args.slice(at));
  }
  if (ALWAYS.has(program) || (!TAKES_TEXT.test(program) && args.some((a) => /^--watch(?:All)?$/.test(a)))) return true;
  if (program === "tail" || program === "journalctl") return args.some((a) => FOLLOWS.test(a));
  if (program === "sleep") return args.some((a) => /[mhd]$/.test(a) || Number.parseFloat(a) >= 10);
  if (program === "tsc") return args.includes("-w");
  if (program === "vite") return !words.some((w) => w === "build" || w === "optimize");
  if (/^(?:docker|docker-compose|podman|podman-compose|kubectl|heroku|fly|flyctl)$/.test(program)) {
    const logs = args.indexOf("logs");
    if (logs >= 0) return args.slice(logs).some((a) => FOLLOWS.test(a) || (a === "--tail" && program === "heroku"));
    return words.includes("up") && !args.some((a) => /^(?:-[a-z]*d[a-z]*|--detach|--wait)$/.test(a));
  }
  if (program === "php" && args.includes("-S")) return true;
  return RUNNERS.has(program) && SERVES.test(words.find((w) => !BETWEEN.has(w)) ?? "");
}

/** Is this shell command one made to keep running (a server, a watcher, a followed log)? */
export function keepsRunning(command: string | string[], cwd: string): boolean {
  return analyzeShell(command, { cwd }).commands.some(goesOn);
}
