import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, relative, resolve } from "node:path";
import { isatty } from "node:tty";
import pkg from "../package.json" with { type: "json" };
import { CONFIG_FILE, ENVIRONMENT_RE, loadConfig, resolveContext, selectContext, validateKms, type ConfigFile, type KmsConfig } from "./config";
import { decryptValue, encryptValue } from "./crypto";
import { detect } from "./detect";
import { EnvFile, formatValue, isEncrypted, NAME_RE, readEnvFile, requireEnvFile, writeEnvFile } from "./envfile";
import { MiljoError } from "./errors";
import { accessHint, createKey, deriveNewKey, describeNewKey } from "./keys";
import { decodeCode, forgetPairing, pairedKey, pairingCode, printGrantInstructions, sendGrant, startPairing, waitForGrant } from "./pairing";
import { describeKms } from "./providers";
import { exec } from "./shell";
import { dim, display, promptHidden, terminalAsker } from "./ui";
import { dataKey, decryptFile, loadEnv, rotateFile, unlock } from "./vault";
import { runWizard } from "./wizard";

const HELP = `miljo ${pkg.version}: share your dev env through git, encrypted with your own KMS

Usage
  mlj [options] <command> [args...]     run a command with an environment's decrypted values
                                        e.g. mlj next dev, mlj -e staging vite
  mlj run [options] -- <command> ...    same, explicit form

Environments (each one is a .env.<name> file, optionally with its own key)
  mlj envs [--check]                     list environments, their keys, and (--check) your access
  mlj envs add <name> [--new-key | --provider p --key k] [-f file]
                                         declare an environment; --new-key creates a key just for it

Values
  mlj init                               guided setup (detects Next.js, Vite, ...), or without a terminal:
                                         --provider aws|gcp|azure|command --key <key> [--project <name>] [--local .env.local]
  mlj set <NAME>... | <NAME=value>...    prompts (hidden) or reads stdin when piped; --plain to skip encryption
  mlj get <NAME>                         print one decrypted value
  mlj ls                                 list names (no KMS access needed)
  mlj rm <NAME>...                       remove values (no KMS access needed)
  mlj encrypt [NAME...]                  encrypt plaintext values in the env file in place
  mlj import <file>                      encrypt every value from another .env file into this one
  mlj export [--format dotenv|json|shell]
  mlj rotate                             new data key, re-wrapped with the configured KMS
  mlj shell                              open $SHELL with the env loaded

Other machines (a VPS or agent sandbox, without cloud credentials)
                                         any command that can't decrypt prints an \`mlj grant\` command
                                         to run on a machine with access; in a terminal it then waits
  mlj pair [--name <machine>]            the same, ahead of time (prints the grant command on stdout)
  mlj grant <code> [--yes]               on a machine with access: sends it the environment's data key
  mlj unpair                             on that machine: forget its key for this environment

Options
  -e, --env <name>      environment (default: $MILJO_ENV, then "defaultEnvironment" or "dev")
  -f, --file <path>     select the environment by its file instead, e.g. -f .env.staging
  -c, --config <path>   config file (default: nearest ${CONFIG_FILE})
  --override            decrypted values replace variables already set in the shell
  --relay <url>         relay for pair/grant (default: $MILJO_RELAY, then "relay" in ${CONFIG_FILE})
  -q, --quiet           no status output
  -h, --help            show help
  -v, --version         show version
`;

interface Flags {
  env?: string;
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
  check?: boolean;
  newKey?: boolean;
  yes?: boolean;
  quiet?: boolean;
  help?: boolean;
  version?: boolean;
}

const VALUE_FLAGS: Record<string, keyof Flags> = {
  "-e": "env",
  "--env": "env",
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
  "--check": "check",
  "--new-key": "newKey",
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

let quiet = false;
const info = (message: string) => quiet || process.stderr.write(`${dim("[miljo]")} ${message}\n`);
const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? "" : "s"}`;
const interactive = () => isatty(0) && isatty(2);

function kmsFromFlags(flags: Flags): KmsConfig | undefined {
  if (!flags.provider && !flags.key) return undefined;
  if (!flags.provider || !flags.key) throw new MiljoError("--provider and --key go together");
  const kms = flags.provider === "command" ? { provider: "command", keyCommand: flags.key } : { provider: flags.provider, key: flags.key };
  validateKms(kms, "--provider");
  return kms;
}

async function run(flags: Flags, argv: string[]) {
  if (argv.length === 0) throw new MiljoError("no command given", "usage: mlj [options] <command> [args...]");
  const ctx = selectContext(flags);
  const { values, overridden } = await loadEnv(ctx);
  // Variables already set (shell exports, CI) win, like dotenv, unless --override.
  const env = flags.override ? { ...process.env, ...values } : { ...values, ...process.env };
  const kept = flags.override ? 0 : Object.keys(values).filter((name) => process.env[name] !== undefined).length;

  const parts = [`injected ${plural(Object.keys(values).length - kept, "variable")}`];
  if (overridden.length) parts.push(`${display(ctx.localOverrides!)}: ${overridden.slice(0, 4).join(", ")}${overridden.length > 4 ? ", …" : ""}`);
  if (kept) parts.push(`kept ${kept} already set in your shell (--override replaces them)`);
  info(`${ctx.environment} (${display(ctx.file)}): ${parts.join(" · ")}`);
  await exec(argv, env);
}

async function set(flags: Flags, args: string[]) {
  if (args.length === 0) throw new MiljoError("nothing to set", "usage: mlj set NAME [NAME=value ...]");
  const ctx = selectContext(flags);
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
    for await (const chunk of process.stdin.setEncoding("utf8")) input += chunk;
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
  info(`set ${[...values.keys()].join(", ")}${flags.plain ? " (plaintext)" : ""} in ${display(ctx.file)}`);
}

async function get(flags: Flags, args: string[]) {
  const [name] = args;
  if (!name || args.length > 1) throw new MiljoError("usage: mlj get NAME");
  const ctx = selectContext(flags);
  const file = requireEnvFile(ctx);
  const value = file.vars().get(name);
  if (value === undefined) throw new MiljoError(`${name} is not set in ${ctx.environment}`);
  process.stdout.write(`${isEncrypted(value) ? decryptValue(ctx, await unlock(ctx, file), name, value) : value}\n`);
}

function list(flags: Flags) {
  const ctx = selectContext(flags);
  const vars = readEnvFile(ctx)?.vars() ?? new Map<string, string>();
  if (vars.size === 0) info(`no values in ${ctx.environment} yet`);
  for (const [name, value] of vars) process.stdout.write(isEncrypted(value) ? `${name}\n` : `${name}  ${dim("(plaintext)")}\n`);
}

function remove(flags: Flags, names: string[]) {
  if (names.length === 0) throw new MiljoError("usage: mlj rm NAME...");
  const ctx = selectContext(flags);
  const file = requireEnvFile(ctx);
  const missing = names.filter((n) => !file.vars().has(n));
  if (missing.length) throw new MiljoError(`not set in ${ctx.environment}: ${missing.join(", ")}`);
  for (const name of names) file.remove(name);
  writeEnvFile(ctx, file);
  info(`removed ${names.join(", ")} from ${display(ctx.file)}`);
}

async function encrypt(flags: Flags, names: string[]) {
  const ctx = selectContext(flags);
  const file = requireEnvFile(ctx);
  const vars = file.vars();
  const missing = names.filter((n) => !vars.has(n));
  if (missing.length) throw new MiljoError(`not in ${display(ctx.file)}: ${missing.join(", ")}`);
  const targets = [...vars].filter(([name, value]) => !isEncrypted(value) && (names.length === 0 || names.includes(name)));
  if (targets.length === 0 && file.meta) return info(`nothing to encrypt in ${display(ctx.file)}`);

  const key = await dataKey(ctx, file);
  for (const [name, value] of targets) file.set(name, encryptValue(ctx, key, name, value));
  writeEnvFile(ctx, file);
  info(`encrypted ${plural(targets.length, "value")} in ${display(ctx.file)} (${describeKms(ctx.kms)})`);
}

async function importFile(flags: Flags, args: string[]) {
  const [path] = args;
  if (!path || args.length > 1) throw new MiljoError("usage: mlj import <file>");
  if (!existsSync(path)) throw new MiljoError(`${path} does not exist`);
  const ctx = selectContext(flags);
  if (resolve(path) === ctx.file) {
    throw new MiljoError(`${path} is the ${ctx.environment} file itself`, `use \`mlj encrypt -e ${ctx.environment}\` to encrypt it in place`);
  }
  const values = EnvFile.parse(readFileSync(path, "utf8"), path).vars();
  const file = readEnvFile(ctx) ?? new EnvFile();
  const added = [...values.keys()].filter((name) => !file.vars().has(name)).length;
  const key = await dataKey(ctx, file);
  for (const [name, value] of values) file.set(name, encryptValue(ctx, key, name, value));
  writeEnvFile(ctx, file);
  info(`imported ${plural(added, "new value")} and updated ${values.size - added} in ${display(ctx.file)}`);
  info(`you can now delete ${path}, or keep it out of git`);
}

async function exportValues(flags: Flags) {
  const format = flags.format ?? "dotenv";
  if (!["dotenv", "json", "shell"].includes(format)) throw new MiljoError(`unknown format "${format}" (expected dotenv, json or shell)`);
  const { values } = await loadEnv(selectContext(flags));
  const entries = Object.entries(values);
  if (format === "json") process.stdout.write(`${JSON.stringify(values, null, 2)}\n`);
  else if (format === "shell") process.stdout.write(entries.map(([name, value]) => `export ${name}='${value.replace(/'/g, `'\\''`)}'\n`).join(""));
  else process.stdout.write(entries.map(([name, value]) => `${name}=${formatValue(value)}\n`).join(""));
}

async function rotate(flags: Flags) {
  const ctx = selectContext(flags);
  const file = requireEnvFile(ctx);
  const count = await rotateFile(ctx, file);
  writeEnvFile(ctx, file);
  info(`re-encrypted ${plural(count, "value")} in ${display(ctx.file)} with a new data key (${describeKms(ctx.kms)})`);
  info("if a value leaked, rotate that credential itself too: re-encrypting can't take it back");
}

async function envs(flags: Flags, args: string[]) {
  if (args[0] === "add") return addEnv(flags, args.slice(1));
  if (args.length) throw new MiljoError(`unknown subcommand "envs ${args[0]}"`, "usage: mlj envs [--check] | mlj envs add <name>");
  const config = loadConfig(flags.config);
  const current = flags.env || process.env.MILJO_ENV || config.defaultEnvironment;
  const contexts = config.environments.map((name) => resolveContext(config, name));

  const rows: string[][] = [["", "ENV", "FILE", "KEY", "VALUES", ...(flags.check ? ["ACCESS"] : [])]];
  for (const ctx of contexts) {
    const name = ctx.environment;
    const sharedWith = contexts.filter((c) => c !== ctx && JSON.stringify(c.kms) === JSON.stringify(ctx.kms)).map((c) => c.environment);
    const file = readEnvFile(ctx);
    const values = [...(file?.vars().values() ?? [])];
    const plain = values.filter((v) => !isEncrypted(v)).length;
    const row = [
      name === current ? "*" : "",
      name,
      display(ctx.file),
      describeKms(ctx.kms) + (sharedWith.length ? ` (same key as ${sharedWith.join(", ")})` : ""),
      !file ? "not created" : !file.meta ? `${plain} plaintext (run mlj encrypt -e ${name})` : plain ? `${values.length} (${plain} plaintext)` : `${values.length}`,
    ];
    if (flags.check) {
      if (!file?.meta || plain === values.length) row.push("n/a (nothing encrypted)");
      else row.push(await unlock(ctx, file, false).then(() => "yes", (err: Error) => `no: ${err.message.split("\n")[0]!.slice(0, 100)}`));
    }
    rows.push(row);
  }
  const widths = rows[0]!.map((_, col) => Math.max(...rows.map((r) => r[col]!.length)));
  for (const row of rows) process.stdout.write(`${row.map((cell, col) => cell.padEnd(widths[col]!)).join("  ").trimEnd()}\n`);
}

async function addEnv(flags: Flags, args: string[]) {
  const [name] = args;
  const usage = "usage: mlj envs add <name> [--new-key | --provider <p> --key <key>] [-f <file>]";
  if (!name || args.length > 1) throw new MiljoError(usage);
  const config = loadConfig(flags.config);
  if (!ENVIRONMENT_RE.test(name)) throw new MiljoError(`invalid environment name "${name}"`);
  if (config.environments.includes(name)) throw new MiljoError(`environment "${name}" already exists`);

  let kms = kmsFromFlags(flags);
  if (flags.newKey) {
    if (kms) throw new MiljoError("use either --new-key or --provider/--key", usage);
    const newKey = config.raw.kms && deriveNewKey(config.raw.kms, config.raw.project, name);
    if (!newKey) {
      throw new MiljoError(
        `--new-key creates the key next to the top-level key in ${CONFIG_FILE}, which must be aws, gcp, azure or 1Password (\`op read\`)`,
        "pass --provider and --key instead",
      );
    }
    info(`creating ${describeNewKey(newKey)}`);
    kms = await createKey(newKey, (command) => info(`$ ${command}`));
  }
  if (!kms && !config.raw.kms) throw new MiljoError(`there is no top-level "kms" to share`, "pass --provider and --key");

  const file = flags.file && relative(dirname(config.path), resolve(flags.file));
  config.raw.environments = { ...config.raw.environments, [name]: { file, kms } };
  writeFileSync(config.path, `${JSON.stringify(config.raw, null, 2)}\n`);
  const ctx = resolveContext(loadConfig(config.path), name);

  info(`added environment "${name}" (${display(ctx.file)}) to ${display(config.path)}`);
  if (kms) {
    info(`only people with access to its key can read it. They need`);
    for (const line of accessHint(kms)) info(`  ${line}`);
  } else {
    info(`it shares the default key: anyone who can decrypt ${config.defaultEnvironment} can decrypt ${name}.`);
    info("to give it its own key, add it with --new-key (or --provider/--key) instead");
  }
  const plaintext = [...(readEnvFile(ctx)?.vars().values() ?? [])].some((v) => !isEncrypted(v));
  info(plaintext ? `next: mlj encrypt -e ${name}` : `next: mlj set NAME -e ${name}  (or mlj import .env.${name}.local -e ${name})`);
}

/** Guided setup in a terminal; otherwise (CI, templates) from --provider and --key. */
async function init(flags: Flags) {
  const kms = kmsFromFlags(flags);
  if (!kms && interactive()) {
    const asker = terminalAsker();
    try {
      return await runWizard(process.cwd(), asker);
    } finally {
      asker.close();
    }
  }
  const path = resolve(flags.config ?? CONFIG_FILE);
  if (existsSync(path)) throw new MiljoError(`${display(path)} already exists`, "add environments with `mlj envs add <name>`");
  if (!kms) throw new MiljoError("missing --provider and --key", "run `mlj init` in a terminal for guided setup, or e.g. mlj init --provider aws --key arn:aws:kms:…");
  const env = flags.env || "dev";
  const config: ConfigFile = {
    project: flags.project || detect(process.cwd()).projectName,
    kms,
    defaultEnvironment: env !== "dev" ? env : undefined,
    environments: flags.local ? { [env]: { localOverrides: flags.local } } : undefined,
  };
  writeFileSync(path, `${JSON.stringify(config, null, 2)}\n`);
  info(`created ${display(path)}. Next: mlj import <file> or mlj set NAME, then commit ${CONFIG_FILE} and .env.${env}`);
}

/**
 * Pair this machine ahead of time. Usually unnecessary: any mlj command that
 * can't decrypt offers the same thing. Here the code goes to stdout, for scripts.
 */
async function pair(flags: Flags, args: string[]) {
  if (args.length) throw new MiljoError("usage: mlj pair [-e <env>] [--name <machine>] [--relay <url>]");
  const ctx = selectContext(flags);
  const file = requireEnvFile(ctx);
  if (!file.meta || ![...file.vars().values()].some(isEncrypted)) {
    throw new MiljoError(`${display(ctx.file)} has no encrypted values yet, so there's nothing to pair for`);
  }
  if (await pairedKey(ctx, file)) return info(`this machine is already paired for ${ctx.project}/${ctx.environment}`);
  const relay = flags.relay || ctx.relay;
  if (!relay) {
    throw new MiljoError(
      "no relay configured for pairing",
      `deploy the relay (relay/ in the miljo repo), then set "relay" in ${CONFIG_FILE}, $MILJO_RELAY, or pass --relay <url>`,
    );
  }
  const pending = startPairing(ctx, file.meta.keyId, relay, flags.name);
  if (!interactive()) {
    process.stdout.write(`mlj grant ${pairingCode(pending)}\n`);
    return info("run that on a machine with access, in a checkout of the project. After that, mlj here picks the key up by itself");
  }
  printGrantInstructions(pending);
  await waitForGrant(ctx, file, pending);
  info(`paired: this machine can now decrypt ${ctx.project}/${ctx.environment}`);
}

/** On a machine with access: send the data key to the machine that printed the code. */
async function grant(flags: Flags, args: string[]) {
  if (args.length !== 1) throw new MiljoError("usage: mlj grant <code>");
  const code = decodeCode(args[0]!);
  const config = loadConfig(flags.config);
  if (config.raw.project !== code.project) {
    throw new MiljoError(
      `this code is for project "${code.project}", but ${display(config.path)} is "${config.raw.project}"`,
      `run \`mlj grant\` in a checkout of ${code.project}`,
    );
  }
  const ctx = resolveContext(config, code.environment);
  const file = requireEnvFile(ctx);
  if (file.meta?.keyId !== code.keyId) {
    throw new MiljoError(
      `${display(ctx.file)} here uses data key ${file.meta?.keyId ?? "(none)"}, but ${code.machine}'s copy uses ${code.keyId}`,
      `get both checkouts onto the same version (e.g. git pull), then run \`mlj pair\` on ${code.machine} again`,
    );
  }
  const what = `${code.project}/${code.environment}`;
  if (!flags.yes) {
    if (!interactive()) throw new MiljoError("refusing to grant access without confirmation", "run it in a terminal, or pass --yes");
    const asker = terminalAsker();
    const ok = await asker.confirm(`Give "${code.machine}" access to ${what}? Anything running there will be able to read its values`, false);
    asker.close();
    if (!ok) return info("cancelled");
  }
  await sendGrant(code, await unlock(ctx, file, false));
  info(`sent: "${code.machine}" can now decrypt ${what} (through ${new URL(code.relay).host}, end-to-end encrypted)`);
  info(`to revoke it later: \`mlj rotate -e ${code.environment}\` and commit. Every paired machine then has to pair again`);
}

/** Forget this machine's key for the environment. Revoking for real is `mlj rotate`. */
function unpair(flags: Flags, args: string[]) {
  if (args.length) throw new MiljoError("usage: mlj unpair [-e <env>]");
  const ctx = selectContext(flags);
  const what = `${ctx.project}/${ctx.environment}`;
  info(forgetPairing(ctx) ? `this machine forgot its key for ${what}` : `this machine wasn't paired for ${what}`);
}

const COMMANDS: Record<string, (flags: Flags, args: string[]) => unknown> = {
  help: () => process.stdout.write(HELP),
  run,
  shell: (flags, args) => run(flags, args.length ? args : [process.env.SHELL || (process.platform === "win32" ? process.env.COMSPEC || "cmd.exe" : "/bin/sh")]),
  init,
  set,
  get,
  ls: list,
  rm: remove,
  encrypt,
  import: importFile,
  export: exportValues,
  rotate,
  envs,
  pair,
  grant,
  unpair,
};

export async function main(argv: string[]): Promise<void> {
  const { command, flags, args } = parseArgs(argv);
  quiet = !!flags.quiet;
  if (flags.help) return void process.stdout.write(HELP);
  if (flags.version) return void process.stdout.write(`${pkg.version}\n`);
  await COMMANDS[command]!(flags, args);
}
