import { spawn, spawnSync, type StdioOptions } from "node:child_process";
import { existsSync } from "node:fs";
import { constants } from "node:os";
import { delimiter, dirname, join } from "node:path";
import { isatty } from "node:tty";
import { MiljoError } from "./errors";

/** For messages: argv as you'd type it in a POSIX shell. */
export function formatArgv(argv: string[]): string {
  return argv.map((a) => (/^[\w@%+=:,./-]+$/.test(a) ? a : `'${a.replace(/'/g, `'\\''`)}'`)).join(" ");
}

/**
 * A string is a shell command line (from miljo.json); argv runs without a
 * shell, so its arguments stay data. Windows needs a shell to find .cmd shims
 * (next.cmd, az.cmd, ...), so argv is quoted for it there.
 */
function spawnCommand(command: string | string[], opts: { stdio: StdioOptions; env: NodeJS.ProcessEnv }) {
  if (typeof command === "string") return spawn(command, { ...opts, shell: true });
  if (process.platform === "win32") {
    return spawn(command.map((a) => (/[\s"&|<>^]/.test(a) ? `"${a.replace(/"/g, '""')}"` : a)).join(" "), { ...opts, shell: true });
  }
  return spawn(command[0]!, command.slice(1), opts);
}

/** Run a command and return its trimmed stdout. */
export function capture(
  command: string | string[],
  opts: {
    /** Label for error messages, e.g. "gcp access token". */
    what: string;
    hint?: string;
    /** Written to stdin. Otherwise stdin is inherited so the command can prompt, e.g. for a login. */
    input?: string;
    env?: Record<string, string>;
    /** Fail if the command prints nothing. */
    required?: boolean;
    /** Keep stderr out of the terminal and put its last lines in the error instead. */
    quiet?: boolean;
  },
): Promise<string> {
  const shown = typeof command === "string" ? command : formatArgv(command);
  return new Promise((resolve, reject) => {
    const child = spawnCommand(command, {
      stdio: [opts.input !== undefined ? "pipe" : opts.quiet ? "ignore" : "inherit", "pipe", opts.quiet ? "pipe" : "inherit"],
      env: { ...process.env, ...opts.env },
    });
    let stdout = "";
    let stderr = "";
    child.stdout!.setEncoding("utf8").on("data", (chunk) => (stdout += chunk));
    child.stderr?.setEncoding("utf8").on("data", (chunk) => (stderr += chunk));
    child.on("error", (e) => reject(new MiljoError(`${opts.what}: could not run \`${shown}\`: ${e.message}`, opts.hint)));
    child.on("close", (code, signal) => {
      stdout = stdout.trim();
      if (code === 0 && (stdout || !opts.required)) return resolve(stdout);
      const status = code === 0 ? "printed nothing" : signal ? `was killed by ${signal}` : code === 127 ? "command not found" : `exited with code ${code}`;
      const lastLines = stderr.trim().split("\n").slice(-3).join("\n    ");
      reject(new MiljoError(`${opts.what}: \`${shown}\` ${status}${lastLines ? `:\n    ${lastLines}` : ""}`, opts.hint));
    });
    if (opts.input !== undefined) {
      child.stdin!.on("error", () => {}); // EPIPE if the command ignores stdin
      child.stdin!.end(opts.input);
    }
  });
}

/** Whether git ignores `path` (which may not exist yet). undefined outside a repo or without git. */
export function gitIgnored(path: string): boolean | undefined {
  const { status } = spawnSync("git", ["check-ignore", "-q", path], { cwd: dirname(path), stdio: "ignore" });
  return status === 0 ? true : status === 1 ? false : undefined;
}

const SIGNALS: NodeJS.Signals[] = process.platform === "win32" ? ["SIGINT", "SIGBREAK", "SIGHUP"] : ["SIGINT", "SIGTERM", "SIGHUP", "SIGQUIT", "SIGUSR2"];

/**
 * Run argv with inherited stdio, forward signals and exit with the child's
 * status, so the wrapper is transparent to Ctrl+C and CI. Like `npm run`,
 * node_modules/.bin from the cwd upwards goes first on PATH, so `mlj next dev`
 * works outside package.json scripts too.
 */
export function exec(argv: string[], env: NodeJS.ProcessEnv): Promise<never> {
  const pathKey = Object.keys(env).find((k) => k.toUpperCase() === "PATH") ?? "PATH";
  const bins: string[] = [];
  for (let dir = process.cwd(); ; dir = dirname(dir)) {
    if (existsSync(join(dir, "node_modules", ".bin"))) bins.push(join(dir, "node_modules", ".bin"));
    if (dirname(dir) === dir) break;
  }
  const child = spawnCommand(argv, { stdio: "inherit", env: { ...env, [pathKey]: [...bins, env[pathKey]].filter(Boolean).join(delimiter) } });

  // On a terminal, Ctrl+C already reaches the child (same process group); forwarding it would deliver it twice.
  const interactive = isatty(0);
  const forward = (signal: NodeJS.Signals) => {
    if (signal !== "SIGINT" || !interactive) child.kill(signal);
  };
  for (const signal of SIGNALS) process.on(signal, forward);

  return new Promise((_, reject) => {
    child.on("error", (err: NodeJS.ErrnoException) => reject(err.code === "ENOENT" ? new MiljoError(`command not found: ${argv[0]}`) : err));
    child.on("exit", (code, signal) => {
      if (!signal) process.exit(code ?? 1);
      // Die the same way the child did so parents (npm, shells, CI) see the signal.
      for (const s of SIGNALS) process.off(s, forward);
      process.kill(process.pid, signal);
      setTimeout(() => process.exit(128 + (constants.signals[signal] ?? 1)), 200);
    });
  });
}
