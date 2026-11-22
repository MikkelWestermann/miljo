import { existsSync } from "node:fs";
import { constants } from "node:os";
import { delimiter, dirname, join, resolve } from "node:path";
import { isatty } from "node:tty";
import { MiljoError } from "./errors";
import { spawnCommand } from "./shell";

type Env = Record<string, string | undefined>;

/**
 * Merge decrypted values into the environment. By default variables that are
 * already set (shell exports, CI) win, like dotenv; `override` flips that.
 */
export function mergeEnv(base: Env, values: Record<string, string>, override: boolean) {
  const env: Env = { ...base };
  let injected = 0;
  let kept = 0;
  for (const [name, value] of Object.entries(values)) {
    if (!override && base[name] !== undefined) {
      kept++;
      continue;
    }
    env[name] = value;
    injected++;
  }
  return { env, injected, kept };
}

/** Prepend node_modules/.bin from cwd upwards, like `npm run`, so `mlj next dev` works outside scripts. */
export function withLocalBins(env: Env, cwd: string): Env {
  const pathKey = Object.keys(env).find((k) => k.toUpperCase() === "PATH") ?? "PATH";
  const bins: string[] = [];
  for (let dir = resolve(cwd); ; dir = dirname(dir)) {
    const bin = join(dir, "node_modules", ".bin");
    if (existsSync(bin)) bins.push(bin);
    if (dirname(dir) === dir) break;
  }
  return { ...env, [pathKey]: [...bins, env[pathKey]].filter(Boolean).join(delimiter) };
}

const SIGNALS: NodeJS.Signals[] =
  process.platform === "win32" ? ["SIGINT", "SIGBREAK", "SIGHUP"] : ["SIGINT", "SIGTERM", "SIGHUP", "SIGQUIT", "SIGUSR2"];

/**
 * Spawn argv (no shell on POSIX) with inherited stdio, forward signals and
 * exit with the child's status, so the wrapper is transparent to Ctrl+C and CI.
 */
export function exec(argv: string[], env: Env): Promise<never> {
  const child = spawnCommand(argv, { stdio: "inherit", env });

  // On a terminal, Ctrl+C already reaches the child (same process group);
  // forwarding it as well would deliver it twice.
  const interactive = isatty(0);
  const handlers = SIGNALS.map((signal) => {
    const handler = () => {
      if (signal === "SIGINT" && interactive) return;
      child.kill(signal);
    };
    process.on(signal, handler);
    return [signal, handler] as const;
  });

  return new Promise((_, reject) => {
    child.on("error", (err: NodeJS.ErrnoException) => {
      reject(err.code === "ENOENT" ? new MiljoError(`command not found: ${argv[0]}`) : err);
    });
    child.on("exit", (code, signal) => {
      for (const [sig, handler] of handlers) process.off(sig, handler);
      if (signal) {
        // Die the same way the child did so parents (npm, shells, CI) see the signal.
        process.kill(process.pid, signal);
        setTimeout(() => process.exit(128 + (constants.signals[signal] ?? 1)), 200);
        return;
      }
      process.exit(code ?? 1);
    });
  });
}
