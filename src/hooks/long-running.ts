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
/** What runs the command after it (its options and assignments first). */
const LAUNCHERS = new Set(["npx", "bunx", "pnpx", "env", "nohup", "time", "exec", "command", "sudo"]);
const ASSIGNMENT = /^[A-Za-z_]\w*=/;

function goesOn(line: readonly string[]): boolean {
  const argv = line.slice(line.findIndex((w) => !ASSIGNMENT.test(w)));
  const program = basename(argv[0] ?? "");
  const args = argv.slice(1);
  const words = args.filter((a) => !a.startsWith("-"));
  if (LAUNCHERS.has(program)) {
    const at = args.findIndex((a) => !a.startsWith("-"));
    return at >= 0 && goesOn(args.slice(at));
  }
  if (ALWAYS.has(program) || args.some((a) => /^--watch(?:All)?$/.test(a))) return true;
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
