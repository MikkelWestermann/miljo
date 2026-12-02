import { spawn, spawnSync, type ChildProcess, type StdioOptions } from "node:child_process";
import { dirname } from "node:path";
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
export function spawnCommand(command: string | string[], opts: { stdio: StdioOptions; env?: NodeJS.ProcessEnv }): ChildProcess {
  if (typeof command === "string") return spawn(command, { ...opts, shell: true });
  if (process.platform === "win32") {
    const line = command.map((a) => (/[\s"&|<>^]/.test(a) ? `"${a.replace(/"/g, '""')}"` : a)).join(" ");
    return spawn(line, { ...opts, shell: true });
  }
  return spawn(command[0]!, command.slice(1), opts);
}

export interface CaptureOptions {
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
}

/** Run a command and return its trimmed stdout. */
export function capture(command: string | string[], opts: CaptureOptions): Promise<string> {
  const shown = typeof command === "string" ? command : formatArgv(command);
  return new Promise((resolve, reject) => {
    const child = spawnCommand(command, {
      stdio: [opts.input !== undefined ? "pipe" : opts.quiet ? "ignore" : "inherit", "pipe", opts.quiet ? "pipe" : "inherit"],
      env: { ...process.env, ...opts.env },
    });
    const out: Buffer[] = [];
    const err: Buffer[] = [];
    child.stdout!.on("data", (chunk: Buffer) => out.push(chunk));
    child.stderr?.on("data", (chunk: Buffer) => err.push(chunk));
    child.on("error", (e) => reject(new MiljoError(`${opts.what}: could not run \`${shown}\`: ${e.message}`, opts.hint)));
    child.on("close", (code, signal) => {
      const stdout = Buffer.concat(out).toString("utf8").trim();
      if (code === 0 && (stdout || !opts.required)) return resolve(stdout);
      const status = code === 0 ? "printed nothing" : signal ? `was killed by ${signal}` : code === 127 ? "command not found" : `exited with code ${code}`;
      const stderr = Buffer.concat(err).toString("utf8").trim().split("\n").slice(-3).join("\n    ");
      reject(new MiljoError(`${opts.what}: \`${shown}\` ${status}${stderr ? `:\n    ${stderr}` : ""}`, opts.hint));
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
