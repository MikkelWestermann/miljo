import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { relative, resolve } from "node:path";
import { isatty } from "node:tty";
import pkg from "../package.json" with { type: "json" };
import {
  addEnvironment,
  checkNewEnvironment,
  CONFIG_FILE,
  display,
  environmentNames,
  loadConfig,
  resolveContext,
  selectContext,
  validateKms,
  type Context,
  type KmsConfig,
} from "./config";
import { detect } from "./detect";
import { parseDotenv, serializeDotenv, serializeShell } from "./dotenv";
import { EnvFile, isEncrypted } from "./envfile";
import { MiljoError } from "./errors";
import { accessHint, createKey, deriveNewKey, describeNewKey } from "./keys";
import { NAME_RE } from "./names";
import { describeKms } from "./providers";
import { exec, mergeEnv, withLocalBins } from "./run";
import { dim, promptHidden, readStdin, terminalAsker } from "./ui";
import { dataKey, decryptFile, encryptValue, loadEnv, readEnvFile, requireEnvFile, rotateFile, unlock, writeEnvFile } from "./vault";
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

Options
  -e, --env <name>      environment (default: $MILJO_ENV, then "defaultEnvironment" or "dev")
  -f, --file <path>     select the environment by its file instead, e.g. -f .env.staging
  -c, --config <path>   config file (default: nearest ${CONFIG_FILE})
  --override            decrypted values replace variables already set in the shell
  -q, --quiet           no status output
  -h, --help            show help
  -v, --version         show version
`;

const COMMANDS = new Set([
  "run",
  "init",
  "set",
  "get",
  "ls",
  "list",
  "rm",
  "unset",
  "encrypt",
  "import",
  "export",
  "rotate",
  "shell",
  "envs",
  "help",
]);
const VALUE_FLAGS: Record<string, string> = {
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
};
const BOOL_FLAGS: Record<string, string> = {
  "--override": "override",
  "--plain": "plain",
  "--check": "check",
  "--new-key": "newKey",
  "-q": "quiet",
  "--quiet": "quiet",
  "-h": "help",
  "--help": "help",
  "-v": "version",
  "--version": "version",
};

type Flags = Record<string, string | boolean | undefined>;
export interface Parsed {
  command: string;
  flags: Flags;
  positionals: string[];
  /** Child argv for run/shell. */
  passthrough: string[];
}

function consumeFlag(argv: string[], i: number, flags: Flags): number {
  const arg = argv[i]!;
  const eq = arg.indexOf("=");
  const name = arg.startsWith("--") && eq > 0 ? arg.slice(0, eq) : arg;
  if (VALUE_FLAGS[name]) {
    const value = eq > 0 && name !== arg ? arg.slice(eq + 1) : argv[i + 1];
    if (value === undefined) throw new MiljoError(`${name} needs a value`);
    flags[VALUE_FLAGS[name]] = value;
    return name !== arg ? i + 1 : i + 2;
  }
  if (BOOL_FLAGS[name] && name === arg) {
    flags[BOOL_FLAGS[name]] = true;
    return i + 1;
  }
  throw new MiljoError(`unknown option ${name}`, "options for the command you run go after its name, e.g. `mlj next dev --turbo`");
}

export function parseArgs(argv: string[]): Parsed {
  const flags: Flags = {};
  let i = 0;
  const isFlag = (a: string) => a.startsWith("-") && a !== "-" && a !== "--";

  while (i < argv.length && isFlag(argv[i]!)) i = consumeFlag(argv, i, flags);
  if (argv[i] === "--") return { command: "run", flags, positionals: [], passthrough: argv.slice(i + 1) };
  const word = argv[i];
  if (word === undefined) {
    return { command: flags.version ? "version" : "help", flags, positionals: [], passthrough: [] };
  }
  if (!COMMANDS.has(word)) return { command: "run", flags, positionals: [], passthrough: argv.slice(i) };
  i++;

  if (word === "run" || word === "shell") {
    while (i < argv.length && isFlag(argv[i]!)) i = consumeFlag(argv, i, flags);
    if (argv[i] === "--") i++;
    return { command: word, flags, positionals: [], passthrough: argv.slice(i) };
  }

  const positionals: string[] = [];
  while (i < argv.length) {
    const arg = argv[i]!;
    if (arg === "--") {
      positionals.push(...argv.slice(i + 1));
      break;
    }
    if (isFlag(arg)) i = consumeFlag(argv, i, flags);
    else {
      positionals.push(arg);
      i++;
    }
  }
  return { command: word, flags, positionals, passthrough: [] };
}

function context(flags: Flags): Context {
  return selectContext({
    cwd: process.cwd(),
    config: flags.config as string,
    env: flags.env as string,
    file: flags.file as string,
  });
}

function info(flags: Flags, message: string) {
  if (!flags.quiet) process.stderr.write(`${dim("[miljo]")} ${message}\n`);
}

function checkName(name: string) {
  if (!NAME_RE.test(name)) throw new MiljoError(`invalid variable name "${name}"`);
}

const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? "" : "s"}`;

function kmsFromFlags(flags: Flags): KmsConfig | undefined {
  const provider = flags.provider as string | undefined;
  const key = flags.key as string | undefined;
  if (!provider && !key) return undefined;
  if (!provider || !key) throw new MiljoError("--provider and --key go together");
  const kms = (provider === "command" ? { provider, keyCommand: key } : { provider, key }) as KmsConfig;
  validateKms(kms);
  return kms;
}

async function run(flags: Flags, argv: string[]) {
  if (argv.length === 0) throw new MiljoError("no command given", "usage: mlj [options] <command> [args...]");
  const ctx = context(flags);
  const { values, overridden } = await loadEnv(ctx);
  const { env, injected, kept } = mergeEnv(process.env, values, Boolean(flags.override));
  const parts = [`injected ${plural(injected, "variable")}`];
  if (overridden.length && ctx.localOverrides) {
    const names = overridden.length > 4 ? `${overridden.slice(0, 4).join(", ")}, …` : overridden.join(", ");
    parts.push(`${display(ctx.localOverrides)}: ${names}`);
  }
  if (kept) parts.push(`kept ${kept} already set in your shell (--override replaces them)`);
  info(flags, `${ctx.environment} (${display(ctx.file)}): ${parts.join(" · ")}`);
  await exec(argv, withLocalBins(env, process.cwd()));
}

async function set(flags: Flags, args: string[]) {
  if (args.length === 0) throw new MiljoError("nothing to set", "usage: mlj set NAME [NAME=value ...]");
  const ctx = context(flags);
  const entries: [string, string][] = [];
  const toPrompt: string[] = [];
  for (const arg of args) {
    const eq = arg.indexOf("=");
    if (eq > 0) entries.push([arg.slice(0, eq), arg.slice(eq + 1)]);
    else toPrompt.push(arg);
  }
  [...entries.map(([n]) => n), ...toPrompt].forEach(checkName);

  if (toPrompt.length && !isatty(0)) {
    if (toPrompt.length > 1) throw new MiljoError("can only read one value from stdin at a time");
    entries.push([toPrompt[0]!, (await readStdin()).replace(/\r?\n$/, "")]);
    toPrompt.length = 0;
  }

  const file = readEnvFile(ctx) ?? new EnvFile();
  // Unlock before prompting so missing KMS access fails before anyone types a secret.
  const { key, created } = flags.plain ? { key: undefined, created: false } : await dataKey(ctx, file);
  for (const name of toPrompt) entries.push([name, await promptHidden(`${name}: `)]);
  for (const [name, value] of entries) file.set(name, key ? encryptValue(ctx, key, name, value) : value);
  writeEnvFile(ctx, file, { newlyEncrypted: created });
  info(flags, `set ${entries.map(([n]) => n).join(", ")}${flags.plain ? " (plaintext)" : ""} in ${display(ctx.file)}`);
}

async function get(flags: Flags, args: string[]) {
  const [name] = args;
  if (!name || args.length > 1) throw new MiljoError("usage: mlj get NAME");
  const ctx = context(flags);
  const file = requireEnvFile(ctx);
  const value = file.vars().get(name);
  if (value === undefined) throw new MiljoError(`${name} is not set in ${ctx.environment}`);
  process.stdout.write(`${isEncrypted(value) ? (await decryptFile(ctx, file))[name] : value}\n`);
}

function list(flags: Flags) {
  const ctx = context(flags);
  const vars = readEnvFile(ctx)?.vars() ?? new Map<string, string>();
  if (vars.size === 0) info(flags, `no values in ${ctx.environment} yet`);
  for (const [name, value] of vars) process.stdout.write(isEncrypted(value) ? `${name}\n` : `${name}  ${dim("(plaintext)")}\n`);
}

function remove(flags: Flags, names: string[]) {
  if (names.length === 0) throw new MiljoError("usage: mlj rm NAME...");
  const ctx = context(flags);
  const file = requireEnvFile(ctx);
  const missing = names.filter((n) => !file.vars().has(n));
  if (missing.length) throw new MiljoError(`not set in ${ctx.environment}: ${missing.join(", ")}`);
  for (const name of names) file.remove(name);
  writeEnvFile(ctx, file);
  info(flags, `removed ${names.join(", ")} from ${display(ctx.file)}`);
}

async function encrypt(flags: Flags, names: string[]) {
  const ctx = context(flags);
  const file = readEnvFile(ctx);
  if (!file) {
    throw new MiljoError(`${display(ctx.file)} does not exist`, `create it, or add values with \`mlj set NAME -e ${ctx.environment}\``);
  }
  const vars = file.vars();
  names.forEach(checkName);
  const missing = names.filter((n) => !vars.has(n));
  if (missing.length) throw new MiljoError(`not in ${display(ctx.file)}: ${missing.join(", ")}`);
  const targets = [...vars].filter(([name, value]) => !isEncrypted(value) && (names.length === 0 || names.includes(name)));
  if (targets.length === 0 && file.meta) return info(flags, `nothing to encrypt in ${display(ctx.file)}`);

  const { key, created } = await dataKey(ctx, file);
  for (const [name, value] of targets) file.set(name, encryptValue(ctx, key, name, value));
  writeEnvFile(ctx, file, { newlyEncrypted: created });
  info(flags, `encrypted ${plural(targets.length, "value")} in ${display(ctx.file)} (${describeKms(ctx.kms)})`);
}

async function importFile(flags: Flags, args: string[]) {
  const [path] = args;
  if (!path || args.length > 1) throw new MiljoError("usage: mlj import <file>");
  if (!existsSync(path)) throw new MiljoError(`${path} does not exist`);
  const ctx = context(flags);
  if (resolve(path) === ctx.file) {
    throw new MiljoError(`${path} is the ${ctx.environment} file itself`, `use \`mlj encrypt -e ${ctx.environment}\` to encrypt it in place`);
  }
  const values = parseDotenv(readFileSync(path, "utf8"));
  Object.keys(values).forEach(checkName);
  const file = readEnvFile(ctx) ?? new EnvFile();
  const existing = file.vars();
  const { key, created } = await dataKey(ctx, file);
  let added = 0;
  for (const [name, value] of Object.entries(values)) {
    if (!existing.has(name)) added++;
    file.set(name, encryptValue(ctx, key, name, value));
  }
  writeEnvFile(ctx, file, { newlyEncrypted: created });
  const updated = Object.keys(values).length - added;
  info(flags, `imported ${plural(added, "new value")} and updated ${updated} in ${display(ctx.file)}`);
  info(flags, `you can now delete ${path}, or keep it out of git`);
}

async function exportValues(flags: Flags) {
  const format = (flags.format as string) ?? "dotenv";
  if (!["dotenv", "json", "shell"].includes(format)) throw new MiljoError(`unknown format "${format}" (expected dotenv, json or shell)`);
  const { values } = await loadEnv(context(flags));
  if (format === "json") process.stdout.write(`${JSON.stringify(values, null, 2)}\n`);
  else if (format === "shell") process.stdout.write(serializeShell(values));
  else process.stdout.write(serializeDotenv(values));
}

async function rotate(flags: Flags) {
  const ctx = context(flags);
  const file = requireEnvFile(ctx);
  const count = await rotateFile(ctx, file);
  writeEnvFile(ctx, file);
  info(flags, `re-encrypted ${plural(count, "value")} in ${display(ctx.file)} with a new data key (${describeKms(ctx.kms)})`);
  info(flags, "if a value leaked, rotate that credential itself too: re-encrypting can't take it back");
}

async function envs(flags: Flags, args: string[]) {
  if (args[0] === "add") return addEnv(flags, args.slice(1));
  if (args.length) throw new MiljoError(`unknown subcommand "envs ${args[0]}"`, "usage: mlj envs [--check] | mlj envs add <name>");
  const config = loadConfig({ cwd: process.cwd(), config: flags.config as string });
  const current = (flags.env as string) || process.env.MILJO_ENV || config.defaultEnvironment;

  const contexts = environmentNames(config).map((name) => {
    try {
      return { name, ctx: resolveContext(config, name) };
    } catch (err) {
      return { name, error: (err as Error).message };
    }
  });
  const byKey = new Map<string, string[]>();
  for (const { name, ctx } of contexts) {
    if (!ctx) continue;
    const id = JSON.stringify(ctx.kms);
    byKey.set(id, [...(byKey.get(id) ?? []), name]);
  }

  const rows: string[][] = [["", "ENV", "FILE", "KEY", "VALUES", ...(flags.check ? ["ACCESS"] : [])]];
  for (const { name, ctx, error } of contexts) {
    const marker = name === current ? "*" : "";
    if (!ctx) {
      rows.push([marker, name, "", `error: ${error}`, ""]);
      continue;
    }
    const sharedWith = byKey.get(JSON.stringify(ctx.kms))!.filter((n) => n !== name);
    const keyLabel = describeKms(ctx.kms) + (sharedWith.length ? ` (same key as ${sharedWith.join(", ")})` : "");
    let values = "not created";
    let access = "";
    try {
      const file = readEnvFile(ctx);
      if (file) {
        const all = [...file.vars().values()];
        const plain = all.filter((v) => !isEncrypted(v)).length;
        values = !file.meta ? `${plain} plaintext (run mlj encrypt -e ${name})` : plain ? `${all.length} (${plain} plaintext)` : `${all.length}`;
        if (flags.check) {
          access = file.meta && all.length > plain ? await checkAccess(ctx, file) : "n/a (nothing encrypted)";
        }
      } else if (flags.check) access = "n/a (not created)";
    } catch (err) {
      values = `error: ${(err as Error).message}`;
    }
    rows.push([marker, name, display(ctx.file), keyLabel, values, ...(flags.check ? [access] : [])]);
  }
  const widths = rows[0]!.map((_, col) => Math.max(...rows.map((r) => (r[col] ?? "").length)));
  for (const row of rows) process.stdout.write(`${row.map((cell, col) => cell.padEnd(widths[col]!)).join("  ").trimEnd()}\n`);
}

async function checkAccess(ctx: Context, file: EnvFile): Promise<string> {
  try {
    await unlock(ctx, file.meta!);
    return "yes";
  } catch (err) {
    return `no: ${(err as Error).message.split("\n")[0]!.slice(0, 100)}`;
  }
}

async function addEnv(flags: Flags, args: string[]) {
  const [name] = args;
  const usage = "usage: mlj envs add <name> [--new-key | --provider <p> --key <key>] [-f <file>]";
  if (!name || args.length > 1) throw new MiljoError(usage);
  const config = loadConfig({ cwd: process.cwd(), config: flags.config as string });
  let kms = kmsFromFlags(flags);
  if (flags.newKey) {
    if (kms) throw new MiljoError("use either --new-key or --provider/--key", usage);
    checkNewEnvironment(config, name);
    const newKey = config.raw.kms && deriveNewKey(config.raw.kms, config.project, name);
    if (!newKey) {
      throw new MiljoError(
        `--new-key creates the key next to the top-level key in ${CONFIG_FILE}, which must be aws, gcp, azure or 1Password (\`op read\`)`,
        "pass --provider and --key instead",
      );
    }
    info(flags, `creating ${describeNewKey(newKey)}`);
    kms = await createKey(newKey, { log: (command) => info(flags, `$ ${command}`) });
  }
  const file = flags.file ? relative(config.root, resolve(flags.file as string)) : undefined;
  addEnvironment(config, name, { ...(file ? { file } : {}), ...(kms ? { kms } : {}) });
  const ctx = resolveContext(config, name);

  info(flags, `added environment "${name}" (${display(ctx.file)}) to ${display(config.configPath)}`);
  if (kms) {
    info(flags, `only people with access to its key can read it. They need`);
    for (const line of accessHint(kms)) info(flags, `  ${line}`);
  } else {
    info(flags, `it shares the default key: anyone who can decrypt ${config.defaultEnvironment} can decrypt ${name}.`);
    info(flags, "to give it its own key, add it with --new-key (or --provider/--key) instead");
  }
  const existing = readEnvFile(ctx);
  info(flags, existing && !existing.meta ? `next: mlj encrypt -e ${name}` : `next: mlj set NAME -e ${name}  (or mlj import .env.${name}.local -e ${name})`);
}

/** Guided setup in a terminal; otherwise (CI, templates) from flags alone. */
async function init(flags: Flags) {
  const scripted = flags.provider || flags.key || flags.project || flags.local || flags.config || flags.env;
  if (!scripted && isatty(0) && isatty(2)) {
    const asker = terminalAsker();
    try {
      return await runWizard(process.cwd(), asker);
    } finally {
      asker.close();
    }
  }
  const path = resolve((flags.config as string) ?? CONFIG_FILE);
  if (existsSync(path)) throw new MiljoError(`${display(path)} already exists`, "add environments with `mlj envs add <name>`");
  const kms = kmsFromFlags(flags);
  if (!kms) throw new MiljoError("missing --provider and --key", "run `mlj init` in a terminal for guided setup, or e.g. mlj init --provider aws --key arn:aws:kms:…");
  const env = (flags.env as string) || "dev";
  const local = flags.local as string | undefined;
  const config = {
    project: (flags.project as string) || detect(process.cwd()).projectName,
    kms,
    ...(env !== "dev" ? { defaultEnvironment: env } : {}),
    ...(local ? { environments: { [env]: { localOverrides: local } } } : {}),
  };
  writeFileSync(path, `${JSON.stringify(config, null, 2)}\n`);
  info(flags, `created ${display(path)}. Next: mlj import <file> or mlj set NAME, then commit ${CONFIG_FILE} and .env.${env}`);
}

export async function main(argv: string[]): Promise<void> {
  const { command, flags, positionals, passthrough } = parseArgs(argv);
  if (flags.help || command === "help") return void process.stdout.write(HELP);
  if (flags.version || command === "version") return void process.stdout.write(`${pkg.version}\n`);
  switch (command) {
    case "run":
      return run(flags, passthrough);
    case "shell": {
      const shell = process.env.SHELL || (process.platform === "win32" ? process.env.COMSPEC || "cmd.exe" : "/bin/sh");
      return run(flags, passthrough.length ? passthrough : [shell]);
    }
    case "init":
      return init(flags);
    case "set":
      return set(flags, positionals);
    case "get":
      return get(flags, positionals);
    case "ls":
    case "list":
      return list(flags);
    case "rm":
    case "unset":
      return remove(flags, positionals);
    case "encrypt":
      return encrypt(flags, positionals);
    case "import":
      return importFile(flags, positionals);
    case "export":
      return exportValues(flags);
    case "rotate":
      return rotate(flags);
    case "envs":
      return envs(flags, positionals);
  }
}
