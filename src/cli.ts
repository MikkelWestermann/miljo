import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { isatty } from "node:tty";
import pkg from "../package.json" with { type: "json" };
import { CONFIG_FILE, DEFAULT_FILE, kmsFromFlags, loadConfig, selectFile, type ConfigFile } from "./config";
import { formatValue } from "./dotenv";
import { EnvFile, isEncrypted, NAME_RE } from "./envfile";
import { MiljoError } from "./errors";
import { forgetKeys, storedKey } from "./machine";
import { decodeCode, pairingCode, printGrantInstructions, sendGrant, startPairing, waitForGrant } from "./pairing";
import { describeKms } from "./providers";
import { exec } from "./run";
import { dim, display, promptHidden, terminalAsker } from "./ui";
import {
  dataKey,
  decryptFile,
  encryptValue,
  fileFlag,
  loadEnv,
  pairingPath,
  readEnvFile,
  relayFor,
  requireEnvFile,
  rotateFile,
  unlock,
  verifyDataKey,
  writeEnvFile,
} from "./vault";
import { runWizard } from "./wizard";

const HELP = `miljo ${pkg.version}: share your dev env through git, encrypted with your own KMS

Usage
  mlj [options] <command> [args...]     run a command with the env file's decrypted values
                                        e.g. mlj next dev, mlj -f .env.staging vite
  mlj run [options] -- <command> ...    same, explicit form

Values (each env file's header says which key it's encrypted with)
  mlj init                               guided setup (detects Next.js, Vite, ...), or without a terminal:
                                         --provider aws|gcp|azure|1password|command --key <key> [--project <name>]
  mlj set <NAME>... | <NAME=value>...    prompts (hidden) or reads stdin when piped; --plain to skip encryption
  mlj get <NAME>                         print one decrypted value
  mlj ls                                 list names (no KMS access needed)
  mlj rm <NAME>...                       remove values (no KMS access needed)
  mlj encrypt [NAME...]                  encrypt plaintext values in the env file in place
  mlj import <file>                      encrypt every value from another .env file into this one
  mlj export [--format dotenv|json|shell]
  mlj rotate [--provider p --key k]      new data key; with --provider/--key, move the file to another key
  mlj shell                              open $SHELL with the env loaded

Other machines (a VPS or agent sandbox, without cloud credentials)
                                         any command that can't decrypt prints an \`mlj grant\` command
                                         to run on a machine with access; in a terminal it then waits
  mlj pair [--name <machine>]            the same, ahead of time (prints the grant command on stdout)
  mlj grant <code> [--yes]               on a machine with access: sends it the file's data key
  mlj unpair                             on that machine: forget its key for the file

Options (each also has a variable, and all but -c a key in ${CONFIG_FILE}, which is optional)
  -f, --file <path>     env file (default: $MILJO_FILE, "file" in ${CONFIG_FILE}, then ${DEFAULT_FILE})
  --provider, --key     key for a new file ("kms"). For --provider command, --key is the command
                        ($MILJO_KEY_COMMAND, or $MILJO_WRAP_COMMAND + $MILJO_UNWRAP_COMMAND)
  --local <path>        personal plaintext overrides on top, e.g. .env.local ($MILJO_LOCAL, "local")
  --relay <url>         relay for handing keys to other machines ($MILJO_RELAY, "relay")
  --project <name>      project name for a new file ($MILJO_PROJECT, "project")
  -c, --config <path>   config file (default: nearest ${CONFIG_FILE}, if any)
  --override            decrypted values replace variables already set in the shell
  -q, --quiet           no status output
  -h, --help            show help
  -v, --version         show version
`;

export interface Flags {
  file?: string;
  config?: string;
  format?: string;
  provider?: string;
  key?: string;
  project?: string;
  local?: string;
  name?: string;
  relay?: string;
  override?: boolean;
  plain?: boolean;
  yes?: boolean;
  quiet?: boolean;
  help?: boolean;
  version?: boolean;
}

const VALUE_FLAGS: Record<string, keyof Flags> = {
  "-f": "file",
  "--file": "file",
  "-c": "config",
  "--config": "config",
  "--format": "format",
  "--provider": "provider",
  "--key": "key",
  "--project": "project",
  "--local": "local",
  "--name": "name",
  "--relay": "relay",
};
const BOOL_FLAGS: Record<string, keyof Flags> = {
  "--override": "override",
  "--plain": "plain",
  "-y": "yes",
  "--yes": "yes",
  "-q": "quiet",
  "--quiet": "quiet",
  "-h": "help",
  "--help": "help",
  "-v": "version",
  "--version": "version",
};

/**
 * Options before the first word belong to mlj. A word that isn't a subcommand
 * starts the command to run, and everything from there on is passed to it.
 */
export function parseArgs(argv: string[]): { command: string; flags: Flags; args: string[] } {
  const flags: Record<string, string | boolean> = {};
  const isFlag = (i: number) => argv[i]?.startsWith("-") && argv[i] !== "-" && argv[i] !== "--";
  /** Read the option at argv[i]; returns the index after it. */
  const option = (i: number): number => {
    const arg = argv[i]!;
    const eq = arg.startsWith("--") ? arg.indexOf("=") : -1;
    const name = eq > 0 ? arg.slice(0, eq) : arg;
    if (VALUE_FLAGS[name]) {
      const value = eq > 0 ? arg.slice(eq + 1) : argv[i + 1];
      if (value === undefined) throw new MiljoError(`${name} needs a value`);
      flags[VALUE_FLAGS[name]] = value;
      return eq > 0 ? i + 1 : i + 2;
    }
    if (BOOL_FLAGS[name] && eq < 0) {
      flags[BOOL_FLAGS[name]] = true;
      return i + 1;
    }
    throw new MiljoError(`unknown option ${name}`, "options for the command you run go after its name, e.g. `mlj next dev --turbo`");
  };

  let i = 0;
  while (isFlag(i)) i = option(i);
  const word = argv[i];
  if (word === undefined) return { command: "help", flags, args: [] };
  if (word === "--") return { command: "run", flags, args: argv.slice(i + 1) };
  if (!Object.hasOwn(COMMANDS, word)) return { command: "run", flags, args: argv.slice(i) };
  i++;

  if (word === "run" || word === "shell") {
    while (isFlag(i)) i = option(i);
    return { command: word, flags, args: argv.slice(argv[i] === "--" ? i + 1 : i) };
  }
  const args: string[] = [];
  while (i < argv.length) {
    if (argv[i] === "--") {
      args.push(...argv.slice(i + 1));
      break;
    }
    if (isFlag(i)) i = option(i);
    else args.push(argv[i++]!);
  }
  return { command: word, flags, args };
}

function info(flags: Flags, message: string) {
  if (!flags.quiet) process.stderr.write(`${dim("[miljo]")} ${message}\n`);
}

const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? "" : "s"}`;

async function run(flags: Flags, argv: string[]) {
  if (argv.length === 0) throw new MiljoError("no command given", "usage: mlj [options] <command> [args...]");
  const ctx = selectFile(flags);
  const { values, overridden } = await loadEnv(ctx);
  // Variables already set (shell exports, CI) win, like dotenv, unless --override.
  const env = flags.override ? { ...process.env, ...values } : { ...values, ...process.env };
  const kept = flags.override ? 0 : Object.keys(values).filter((name) => process.env[name] !== undefined).length;

  const parts = [`injected ${plural(Object.keys(values).length - kept, "variable")}`];
  if (overridden.length) {
    const names = overridden.length > 4 ? `${overridden.slice(0, 4).join(", ")}, …` : overridden.join(", ");
    parts.push(`${display(ctx.local!)}: ${names}`);
  }
  if (kept) parts.push(`kept ${kept} already set in your shell (--override replaces them)`);
  info(flags, `${display(ctx.file)}: ${parts.join(" · ")}`);
  await exec(argv, env);
}

async function set(flags: Flags, args: string[]) {
  if (args.length === 0) throw new MiljoError("nothing to set", "usage: mlj set NAME [NAME=value ...]");
  const ctx = selectFile(flags);
  const values = new Map<string, string | undefined>();
  for (const arg of args) {
    const eq = arg.indexOf("=");
    values.set(eq > 0 ? arg.slice(0, eq) : arg, eq > 0 ? arg.slice(eq + 1) : undefined);
  }
  const invalid = [...values.keys()].find((name) => !NAME_RE.test(name));
  if (invalid) throw new MiljoError(`invalid variable name "${invalid}"`);

  const missing = [...values.keys()].filter((name) => values.get(name) === undefined);
  if (missing.length && !isatty(0)) {
    if (missing.length > 1) throw new MiljoError("can only read one value from stdin at a time");
    let input = "";
    process.stdin.setEncoding("utf8");
    for await (const chunk of process.stdin) input += chunk;
    values.set(missing[0]!, input.replace(/\r?\n$/, ""));
  }

  const file = readEnvFile(ctx) ?? new EnvFile();
  // Unlock before prompting, so missing KMS access fails before anyone types a secret.
  const key = flags.plain ? undefined : await dataKey(ctx, file);
  for (const [name, given] of values) {
    const value = given ?? (await promptHidden(`${name}: `));
    file.set(name, key ? encryptValue(ctx, key, name, value) : value);
  }
  writeEnvFile(ctx, file);
  info(flags, `set ${[...values.keys()].join(", ")}${flags.plain ? " (plaintext)" : ""} in ${display(ctx.file)}`);
}

async function get(flags: Flags, args: string[]) {
  const [name] = args;
  if (!name || args.length > 1) throw new MiljoError("usage: mlj get NAME");
  const ctx = selectFile(flags);
  const file = requireEnvFile(ctx);
  const value = file.vars().get(name);
  if (value === undefined) throw new MiljoError(`${name} is not set in ${display(ctx.file)}`);
  process.stdout.write(`${isEncrypted(value) ? (await decryptFile(ctx, file))[name] : value}\n`);
}

function list(flags: Flags) {
  const ctx = selectFile(flags);
  const file = readEnvFile(ctx);
  const vars = file?.vars() ?? new Map<string, string>();
  if (file?.meta) {
    const paired = storedKey(ctx.project, ctx.name, file.meta.keyId) ? " · this machine is paired for it" : "";
    info(flags, `${display(ctx.file)}: ${describeKms(file.meta.kms)}${paired}`);
  }
  if (vars.size === 0) info(flags, `no values in ${display(ctx.file)} yet`);
  for (const [name, value] of vars) process.stdout.write(isEncrypted(value) ? `${name}\n` : `${name}  ${dim("(plaintext)")}\n`);
}

function remove(flags: Flags, names: string[]) {
  if (names.length === 0) throw new MiljoError("usage: mlj rm NAME...");
  const ctx = selectFile(flags);
  const file = requireEnvFile(ctx);
  const missing = names.filter((n) => !file.vars().has(n));
  if (missing.length) throw new MiljoError(`not set in ${display(ctx.file)}: ${missing.join(", ")}`);
  for (const name of names) file.remove(name);
  writeEnvFile(ctx, file);
  info(flags, `removed ${names.join(", ")} from ${display(ctx.file)}`);
}

async function encrypt(flags: Flags, names: string[]) {
  const ctx = selectFile(flags);
  const file = readEnvFile(ctx);
  if (!file) throw new MiljoError(`${display(ctx.file)} does not exist`, `create it, or add values with \`mlj set NAME${fileFlag(ctx)}\``);
  const vars = file.vars();
  const missing = names.filter((n) => !vars.has(n));
  if (missing.length) throw new MiljoError(`not in ${display(ctx.file)}: ${missing.join(", ")}`);
  const targets = [...vars].filter(([name, value]) => !isEncrypted(value) && (names.length === 0 || names.includes(name)));
  if (targets.length === 0 && file.meta) return info(flags, `nothing to encrypt in ${display(ctx.file)}`);

  const key = await dataKey(ctx, file);
  for (const [name, value] of targets) file.set(name, encryptValue(ctx, key, name, value));
  writeEnvFile(ctx, file);
  info(flags, `encrypted ${plural(targets.length, "value")} in ${display(ctx.file)} (${describeKms(file.meta!.kms)})`);
}

async function importFile(flags: Flags, args: string[]) {
  const [path] = args;
  if (!path || args.length > 1) throw new MiljoError("usage: mlj import <file>");
  if (!existsSync(path)) throw new MiljoError(`${path} does not exist`);
  const ctx = selectFile(flags);
  if (resolve(path) === ctx.file) throw new MiljoError(`${path} is the file itself`, `use \`mlj encrypt${fileFlag(ctx)}\` to encrypt it in place`);
  const values = EnvFile.parse(readFileSync(path, "utf8"), path).vars();
  const file = readEnvFile(ctx) ?? new EnvFile();
  const added = [...values.keys()].filter((name) => !file.vars().has(name)).length;
  const key = await dataKey(ctx, file);
  for (const [name, value] of values) file.set(name, encryptValue(ctx, key, name, value));
  writeEnvFile(ctx, file);
  info(flags, `imported ${plural(added, "new value")} and updated ${values.size - added} in ${display(ctx.file)}`);
  info(flags, `you can now delete ${path}, or keep it out of git`);
}

async function exportValues(flags: Flags) {
  const format = flags.format ?? "dotenv";
  if (!["dotenv", "json", "shell"].includes(format)) throw new MiljoError(`unknown format "${format}" (expected dotenv, json or shell)`);
  const { values } = await loadEnv(selectFile(flags));
  const entries = Object.entries(values);
  if (format === "json") process.stdout.write(`${JSON.stringify(values, null, 2)}\n`);
  else if (format === "shell") process.stdout.write(entries.map(([name, value]) => `export ${name}='${value.replace(/'/g, `'\\''`)}'\n`).join(""));
  else process.stdout.write(entries.map(([name, value]) => `${name}=${formatValue(value)}\n`).join(""));
}

async function rotate(flags: Flags) {
  const ctx = selectFile(flags);
  const file = requireEnvFile(ctx);
  if (!file.meta) throw new MiljoError(`${display(ctx.file)} has nothing encrypted to rotate`);
  const count = await rotateFile(ctx, file, kmsFromFlags(flags));
  writeEnvFile(ctx, file);
  info(flags, `re-encrypted ${plural(count, "value")} in ${display(ctx.file)} with a new data key (${describeKms(file.meta.kms)})`);
  info(flags, "if a value leaked, rotate that credential itself too: re-encrypting can't take it back");
}

/** Guided setup in a terminal; otherwise from flags alone (CI, templates). */
async function init(flags: Flags) {
  const scripted = flags.provider || flags.key || flags.project || flags.local || flags.config || flags.file;
  if (!scripted && isatty(0) && isatty(2)) {
    const asker = terminalAsker();
    try {
      return await runWizard(process.cwd(), asker);
    } finally {
      asker.close();
    }
  }
  const kms = kmsFromFlags(flags);
  if (!kms) throw new MiljoError("missing --provider and --key", "run `mlj init` in a terminal for guided setup, or e.g. mlj init --provider aws --key arn:aws:kms:…");
  const ctx = selectFile(flags);
  const file = readEnvFile(ctx) ?? new EnvFile();
  if (file.meta) throw new MiljoError(`${display(ctx.file)} is already encrypted (${describeKms(file.meta.kms)})`);
  await dataKey(ctx, file);
  writeEnvFile(ctx, file);
  info(flags, `created ${display(ctx.file)} for ${ctx.project}, encrypted with ${describeKms(kms)}`);

  // Only what can't live in the env file goes in miljo.json: a custom command, and the overrides file.
  const extra: ConfigFile = { ...(kms.provider === "command" ? { kms } : {}), ...(flags.local ? { local: flags.local } : {}) };
  if (Object.keys(extra).length) {
    const path = ctx.configPath ?? join(ctx.root, CONFIG_FILE);
    const existing = ctx.configPath ? (JSON.parse(readFileSync(path, "utf8")) as ConfigFile) : {};
    writeFileSync(path, `${JSON.stringify({ ...existing, ...extra }, null, 2)}\n`);
    info(flags, `${ctx.configPath ? "updated" : "created"} ${display(path)}`);
  }
  info(flags, `next: mlj set NAME${fileFlag(ctx)} or mlj import .env.local${fileFlag(ctx)}, then commit ${display(ctx.file)}`);
}

/**
 * Pair this machine ahead of time. Usually unnecessary: any mlj command that
 * can't decrypt offers the same thing. Here the code goes to stdout, for scripts.
 */
async function pair(flags: Flags, args: string[]) {
  if (args.length) throw new MiljoError("usage: mlj pair [-f <file>] [--name <machine>] [--relay <url>]");
  const ctx = selectFile(flags);
  const file = requireEnvFile(ctx);
  if (!file.meta || ![...file.vars().values()].some(isEncrypted)) {
    throw new MiljoError(`${display(ctx.file)} has no encrypted values yet, so there's nothing to pair for`);
  }
  if (storedKey(ctx.project, ctx.name, file.meta.keyId)) return info(flags, `this machine is already paired for ${display(ctx.file)}`);
  const relay = relayFor(ctx);
  if (!relay) {
    throw new MiljoError(
      "no relay configured for pairing",
      `deploy the relay (relay/ in the miljo repo), then pass --relay <url>, set $MILJO_RELAY, or "relay" in ${CONFIG_FILE}`,
    );
  }
  const { pending } = startPairing({ project: ctx.project, name: ctx.name, file: pairingPath(ctx), keyId: file.meta.keyId, relay, machine: flags.name });
  if (!isatty(0) || !isatty(2)) {
    process.stdout.write(`mlj grant ${pairingCode(pending)}\n`);
    return info(flags, "run that on a machine with access, in a checkout of the project. After that, mlj here picks the key up by itself");
  }
  printGrantInstructions(pending);
  await waitForGrant(pending, (k) => verifyDataKey(ctx, readEnvFile(ctx)!, k));
  info(flags, `paired: this machine can now decrypt ${display(ctx.file)}`);
}

/** On a machine with access: send the data key to the machine that printed the code. */
async function grant(flags: Flags, args: string[]) {
  const [text] = args;
  if (!text || args.length > 1) throw new MiljoError("usage: mlj grant <code>");
  const code = decodeCode(text);
  if (Date.parse(code.expiresAt) <= Date.now()) throw new MiljoError("this pairing code has expired", `run the command on ${code.machine} again for a new one`);
  // The same file as on the other machine: relative to the project root (miljo.json's directory, or here).
  const config = loadConfig(flags.config);
  const path = flags.file ?? join(config ? dirname(config.path) : process.cwd(), code.file);
  const ctx = selectFile({ ...flags, file: path });
  const file = readEnvFile(ctx);
  if (!file?.meta) {
    throw new MiljoError(`${display(ctx.file)} doesn't exist here or isn't encrypted`, `run \`mlj grant\` at the root of a checkout of ${code.project}, or pass -f <file>`);
  }
  if (file.meta.project !== code.project || file.meta.name !== code.name) {
    throw new MiljoError(
      `this code is for ${code.project}'s ${code.file}, but ${display(ctx.file)} here belongs to ${file.meta.project}`,
      `run \`mlj grant\` in a checkout of ${code.project}`,
    );
  }
  if (file.meta.keyId !== code.keyId) {
    throw new MiljoError(
      `${display(ctx.file)} here uses data key ${file.meta.keyId}, but ${code.machine}'s copy uses ${code.keyId}`,
      `get both checkouts onto the same version (e.g. git pull), then run the command on ${code.machine} again`,
    );
  }
  if (!flags.yes) {
    if (!isatty(0) || !isatty(2)) throw new MiljoError("refusing to grant access without confirmation", "run it in a terminal, or pass --yes");
    const asker = terminalAsker();
    let ok: boolean;
    try {
      ok = await asker.confirm(`Give "${code.machine}" access to ${display(ctx.file)}? Anything running there will be able to read its values`, false);
    } finally {
      asker.close();
    }
    if (!ok) return info(flags, "cancelled");
  }
  const key = await unlock(ctx, file.meta, { pair: false });
  await sendGrant(code, key);
  info(flags, `sent: "${code.machine}" can now decrypt ${display(ctx.file)} (through ${new URL(code.relay).host}, end-to-end encrypted)`);
  info(flags, `to revoke it later: \`mlj rotate${fileFlag(ctx)}\` and commit. Every paired machine then has to pair again`);
}

/** Forget this machine's key for the file. Revoking for real is `mlj rotate`. */
function unpair(flags: Flags, args: string[]) {
  if (args.length) throw new MiljoError("usage: mlj unpair [-f <file>]");
  const ctx = selectFile(flags);
  const removed = forgetKeys(ctx.project, ctx.name);
  info(flags, removed ? `this machine forgot its key for ${display(ctx.file)}` : `this machine wasn't paired for ${display(ctx.file)}`);
}

const COMMANDS: Record<string, (flags: Flags, args: string[]) => unknown> = {
  help: () => process.stdout.write(HELP),
  run,
  shell: (flags, args) => {
    const shell = process.env.SHELL || (process.platform === "win32" ? process.env.COMSPEC || "cmd.exe" : "/bin/sh");
    return run(flags, args.length ? args : [shell]);
  },
  init,
  set,
  get,
  ls: list,
  list,
  rm: remove,
  unset: remove,
  encrypt,
  import: importFile,
  export: exportValues,
  rotate,
  pair,
  grant,
  unpair,
};

export async function main(argv: string[]): Promise<void> {
  const { command, flags, args } = parseArgs(argv);
  if (flags.help) return void process.stdout.write(HELP);
  if (flags.version) return void process.stdout.write(`${pkg.version}\n`);
  await COMMANDS[command]!(flags, args);
}
