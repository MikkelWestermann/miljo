import { existsSync } from "node:fs";
import { constants } from "node:os";
import { delimiter, dirname, join } from "node:path";
import { isatty } from "node:tty";
import { MiljoError } from "./errors";
import { spawnCommand } from "./shell";

const SIGNALS: NodeJS.Signals[] =
  process.platform === "win32" ? ["SIGINT", "SIGBREAK", "SIGHUP"] : ["SIGINT", "SIGTERM", "SIGHUP", "SIGQUIT", "SIGUSR2"];

/**
 * Run argv (no shell on POSIX) with inherited stdio, forward signals and exit
 * with the child's status, so the wrapper is transparent to Ctrl+C and CI.
 * Like `npm run`, node_modules/.bin from the cwd upwards goes first on PATH,
 * so `mlj next dev` works outside package.json scripts too.
 */
export function exec(argv: string[], env: NodeJS.ProcessEnv): Promise<never> {
  const pathKey = Object.keys(env).find((k) => k.toUpperCase() === "PATH") ?? "PATH";
  const bins: string[] = [];
  for (let dir = process.cwd(); ; dir = dirname(dir)) {
    if (existsSync(join(dir, "node_modules", ".bin"))) bins.push(join(dir, "node_modules", ".bin"));
    if (dirname(dir) === dir) break;
  }
  const child = spawnCommand(argv, { stdio: "inherit", env: { ...env, [pathKey]: [...bins, env[pathKey]].filter(Boolean).join(delimiter) } });

  // On a terminal, Ctrl+C already reaches the child (same process group);
  // forwarding it as well would deliver it twice.
  const interactive = isatty(0);
  const forward = (signal: NodeJS.Signals) => {
    if (signal !== "SIGINT" || !interactive) child.kill(signal);
  };
  for (const signal of SIGNALS) process.on(signal, forward);

  return new Promise((_, reject) => {
    child.on("error", (err: NodeJS.ErrnoException) => {
      reject(err.code === "ENOENT" ? new MiljoError(`command not found: ${argv[0]}`) : err);
    });
    child.on("exit", (code, signal) => {
      for (const s of SIGNALS) process.off(s, forward);
      if (!signal) process.exit(code ?? 1);
      // Die the same way the child did so parents (npm, shells, CI) see the signal.
      process.kill(process.pid, signal);
      setTimeout(() => process.exit(128 + (constants.signals[signal] ?? 1)), 200);
    });
  });
}
