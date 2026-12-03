import { existsSync, readFileSync } from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import { EnvFile } from "./envfile";
import { MiljoError } from "./errors";

/*
 * miljo needs no config: each env file's #miljo header says which key it's
 * encrypted with. miljo.json is optional, for things that can't or shouldn't
 * live in a committed env file (custom commands, endpoints) and for defaults.
 * Every setting can also be given per command, as a flag or variable.
 */

export const CONFIG_FILE = "miljo.json";
export const DEFAULT_FILE = ".env.dev";
/** Valid project names. */
export const PROJECT_RE = /^[\w.@/-]+$/;

export type AwsKms = {
  provider: "aws";
  /** Key ARN (recommended: the region is taken from it), key id or alias. */
  key: string;
  region?: string;
  profile?: string;
  /** Command printing credential_process JSON. Default: `aws configure export-credentials --format process`. */
  credentialsCommand?: string;
  endpoint?: string;
};
export type GcpKms = {
  provider: "gcp";
  /** projects/<p>/locations/<l>/keyRings/<r>/cryptoKeys/<k> */
  key: string;
  /** Default: `gcloud auth print-access-token`. */
  tokenCommand?: string;
  endpoint?: string;
};
export type AzureKms = {
  provider: "azure";
  /** https://<vault>.vault.azure.net/keys/<name>[/<version>] (RSA key) */
  key: string;
  /** Default: `az account get-access-token --resource https://vault.azure.net --query accessToken -o tsv`. */
  tokenCommand?: string;
};
export type OnePasswordKms = {
  provider: "1password";
  /** Secret reference, e.g. op://Engineering/miljo acme-web/password. miljo runs `op read` on it. */
  key: string;
};
export type CommandKms = {
  provider: "command";
  /** Prints a master secret. The data key is wrapped locally with it. */
  keyCommand?: string;
  /** Reads a base64 data key on stdin, prints the wrapped key. */
  wrapCommand?: string;
  /** Reads the wrapped key on stdin, prints the base64 data key. */
  unwrapCommand?: string;
};
export type KmsConfig = AwsKms | GcpKms | AzureKms | OnePasswordKms | CommandKms;

/** miljo.json. Everything is optional. */
export interface ConfigFile {
  /** Project name for new env files (default: package.json name, then the directory name). */
  project?: string;
  /** Env file used when no -f / $MILJO_FILE is given (default: .env.dev). */
  file?: string;
  /** Key for new env files, plus settings (profile, endpoint, commands) used with that provider. */
  kms?: KmsConfig;
  /** Personal, git-ignored plaintext file whose values override the shared ones on your machine. */
  local?: string;
  /** Relay for handing keys to other machines. */
  relay?: string;
}

export interface Options {
  config?: string;
  file?: string;
  provider?: string;
  key?: string;
  project?: string;
  local?: string;
  relay?: string;
}

/** Everything a command needs to know about the selected env file. */
export interface Context {
  /** Absolute path of the env file. */
  file: string;
  /** Project and name the values are bound to: from the file's header, or chosen for a new file. */
  project: string;
  name: string;
  /** Key for a new file, and settings used with the file's own key when the provider matches. */
  kms?: KmsConfig;
  /** Absolute path of the personal overrides file, if any. */
  local?: string;
  relay?: string;
  /** miljo.json's directory, or the cwd. Default paths resolve against it. */
  root: string;
  /** Path of miljo.json, if there is one. */
  configPath?: string;
}

/** The nearest miljo.json from the cwd upwards (or the given path), if any. */
export function loadConfig(path?: string): { path: string; raw: ConfigFile } | undefined {
  if (path && !existsSync(path)) throw new MiljoError(`${path} does not exist`);
  if (!path) {
    for (let dir = process.cwd(); ; dir = dirname(dir)) {
      if (existsSync(join(dir, CONFIG_FILE))) {
        path = join(dir, CONFIG_FILE);
        break;
      }
      if (dirname(dir) === dir) return undefined;
    }
  }
  let raw: ConfigFile;
  try {
    raw = JSON.parse(readFileSync(path, "utf8"));
  } catch (err) {
    throw new MiljoError(`could not parse ${path}: ${(err as Error).message}`);
  }
  if (!raw || typeof raw !== "object") throw new MiljoError(`${path} must be a JSON object`);
  for (const field of ["project", "file", "local", "relay"] as const) {
    if (raw[field] !== undefined && typeof raw[field] !== "string") throw new MiljoError(`${CONFIG_FILE}: "${field}" must be a string`);
  }
  if (raw.project !== undefined && !PROJECT_RE.test(raw.project)) throw new MiljoError(`${CONFIG_FILE}: "project" must be a name like "acme-web"`);
  if (raw.kms !== undefined) validateKms(raw.kms, "kms");
  return { path: resolve(path), raw };
}

/** A key given with --provider/--key. For "command", --key is the key command. */
export function kmsFromFlags(opts: Options): KmsConfig | undefined {
  if (!opts.provider && !opts.key) return undefined;
  if (!opts.provider || !opts.key) throw new MiljoError("--provider and --key go together");
  const kms = opts.provider === "command" ? { provider: "command", keyCommand: opts.key } : { provider: opts.provider, key: opts.key };
  validateKms(kms, "--provider");
  return kms;
}

/** A custom command key from $MILJO_KEY_COMMAND, or $MILJO_WRAP_COMMAND + $MILJO_UNWRAP_COMMAND. */
function kmsFromEnv(): KmsConfig | undefined {
  const { MILJO_KEY_COMMAND: keyCommand, MILJO_WRAP_COMMAND: wrapCommand, MILJO_UNWRAP_COMMAND: unwrapCommand } = process.env;
  if (keyCommand) return { provider: "command", keyCommand };
  if (wrapCommand || unwrapCommand) {
    const kms = { provider: "command", wrapCommand, unwrapCommand };
    validateKms(kms, "$MILJO_WRAP_COMMAND/$MILJO_UNWRAP_COMMAND");
    return kms;
  }
  return undefined;
}

/** The label values are bound to, from the file name: .env.dev → dev, .env → env. */
export function nameFor(file: string): string {
  const base = basename(file);
  return (base.startsWith(".env.") ? base.slice(5) : base.replace(/^\./, "")) || "env";
}

/** Project name for a new file: package.json's name, else the directory name. */
export function detectProject(dir: string): string {
  try {
    const name = JSON.parse(readFileSync(join(dir, "package.json"), "utf8")).name;
    if (typeof name === "string" && name) return name.replace(/^@/, "").replace(/\//g, "-");
  } catch {}
  return basename(dir).replace(/[^\w.@/-]/g, "-") || "app";
}

/**
 * Pick the env file and settings: flags first, then $MILJO_* variables, then
 * miljo.json, then defaults. An existing file's header decides project and name.
 */
export function selectFile(opts: Options): Context {
  const config = loadConfig(opts.config);
  const root = config ? dirname(config.path) : process.cwd();
  const fromRoot = (p?: string) => p && resolve(root, p);
  const fromCwd = (p?: string) => p && resolve(p);

  const file = fromCwd(opts.file || process.env.MILJO_FILE) || fromRoot(config?.raw.file) || resolve(root, DEFAULT_FILE);
  const kms = kmsFromFlags(opts) ?? kmsFromEnv() ?? config?.raw.kms;
  const meta = existsSync(file) ? EnvFile.parse(readFileSync(file, "utf8"), file).meta : undefined;
  const project = meta?.project ?? opts.project ?? process.env.MILJO_PROJECT ?? config?.raw.project ?? detectProject(root);
  if (!PROJECT_RE.test(project)) throw new MiljoError(`invalid project name "${project}"`);
  return {
    file,
    project,
    name: meta?.name ?? nameFor(file),
    kms,
    local: fromCwd(opts.local || process.env.MILJO_LOCAL) || fromRoot(config?.raw.local),
    relay: opts.relay || process.env.MILJO_RELAY || config?.raw.relay,
    root,
    configPath: config?.path,
  };
}

export function validateKms(kms: unknown, where: string): asserts kms is KmsConfig {
  if (!kms || typeof kms !== "object") throw new MiljoError(`${CONFIG_FILE}: "${where}" must be an object`);
  const k = kms as Record<string, unknown>;
  for (const [field, value] of Object.entries(k)) {
    if (value !== undefined && typeof value !== "string") throw new MiljoError(`"${where}.${field}" must be a string`);
  }
  if (k.provider === "aws" || k.provider === "gcp" || k.provider === "azure") {
    if (!k.key) throw new MiljoError(`"${where}.key" is required for provider "${k.provider}"`);
  } else if (k.provider === "1password") {
    if (typeof k.key !== "string" || !ONE_PASSWORD_REF.test(k.key)) throw new MiljoError(`"${where}.key" must be a 1Password reference like op://<vault>/<item>/<field>`);
  } else if (k.provider === "command") {
    if (Boolean(k.keyCommand) === Boolean(k.wrapCommand && k.unwrapCommand)) {
      throw new MiljoError(`provider "command" needs either "keyCommand" or both "wrapCommand" and "unwrapCommand" (${where})`);
    }
  } else {
    throw new MiljoError(`unknown provider ${JSON.stringify(k.provider)} in "${where}" (expected aws, gcp, azure, 1password or command)`);
  }
}

/** op://vault/item/field (or with a section): no control characters, passed to `op read` as one argument. */
export const ONE_PASSWORD_REF = /^op:\/\/[^/\x00-\x1f]+\/[^/\x00-\x1f]+(\/[^/\x00-\x1f]+){1,2}$/;
