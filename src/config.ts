import { existsSync, readFileSync } from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import { MiljoError } from "./errors";
import { display } from "./ui";

export const CONFIG_FILE = "miljo.json";
/** Valid environment names (also used in file names). */
export const ENVIRONMENT_RE = /^[\w-][\w.-]*$/;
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
export type CommandKms = {
  provider: "command";
  /** Prints a master secret (e.g. `op read op://dev/miljo/key`). The data key is wrapped locally with it. */
  keyCommand?: string;
  /** Reads a base64 data key on stdin, prints the wrapped key. */
  wrapCommand?: string;
  /** Reads the wrapped key on stdin, prints the base64 data key. */
  unwrapCommand?: string;
};
export type KmsConfig = AwsKms | GcpKms | AzureKms | CommandKms;

export interface EnvironmentConfig {
  /** Key for this environment. Defaults to the top-level `kms`. */
  kms?: KmsConfig;
  /** Env file, relative to miljo.json. Defaults to `.env.<name>`. */
  file?: string;
  /** Personal, git-ignored plaintext file (e.g. ".env.local") whose values override the shared ones on your machine. Opt-in. */
  localOverrides?: string;
}

/** miljo.json */
export interface ConfigFile {
  project: string;
  /** Default key for every environment that doesn't set its own. */
  kms?: KmsConfig;
  /** Environment used when no -e/-f/MILJO_ENV is given. Defaults to "dev". */
  defaultEnvironment?: string;
  environments?: Record<string, EnvironmentConfig>;
  /** Relay used by `mlj pair` to hand data keys to other machines. Defaults to miljo's public relay. */
  relay?: string;
}

export interface Config {
  path: string;
  raw: ConfigFile;
  defaultEnvironment: string;
  /** Declared environments, default first. */
  environments: string[];
}

/** Everything a command needs to know about the selected project + environment. */
export interface Context {
  project: string;
  environment: string;
  kms: KmsConfig;
  /** Absolute path of the environment's .env file. */
  file: string;
  /** Absolute path of the personal overrides file, if configured. */
  localOverrides?: string;
  /** "relay" from miljo.json, for pairing. */
  relay?: string;
}

/** Load and validate miljo.json: the given path, or the nearest one from the cwd upwards. */
export function loadConfig(path?: string): Config {
  if (!path) {
    for (let dir = process.cwd(); !path; dir = dirname(dir)) {
      if (existsSync(join(dir, CONFIG_FILE))) path = join(dir, CONFIG_FILE);
      else if (dirname(dir) === dir) break;
    }
  }
  if (!path || !existsSync(path)) {
    throw new MiljoError(`no ${CONFIG_FILE} found in ${process.cwd()} or any parent directory`, "run `mlj init` to create one");
  }
  let raw: ConfigFile;
  try {
    raw = JSON.parse(readFileSync(path, "utf8"));
  } catch (err) {
    throw new MiljoError(`could not parse ${path}: ${(err as Error).message}`);
  }
  if (typeof raw.project !== "string" || !PROJECT_RE.test(raw.project)) {
    throw new MiljoError(`${CONFIG_FILE}: "project" must be a name like "acme-web"`);
  }
  if (raw.kms) validateKms(raw.kms, "kms");
  if (raw.relay !== undefined && typeof raw.relay !== "string") throw new MiljoError(`${CONFIG_FILE}: "relay" must be a URL`);
  const defaultEnvironment = raw.defaultEnvironment ?? "dev";
  const environments = [...new Set([defaultEnvironment, ...Object.keys(raw.environments ?? {})])];
  for (const name of environments) {
    if (!ENVIRONMENT_RE.test(name)) throw new MiljoError(`invalid environment name "${name}"`);
    const kms = raw.environments?.[name]?.kms;
    if (kms) validateKms(kms, `environments.${name}.kms`);
  }
  return { path: resolve(path), raw, defaultEnvironment, environments };
}

export function resolveContext(config: Config, environment: string): Context {
  if (!config.environments.includes(environment)) {
    // Refuse instead of silently falling back to the default key: a typo or a
    // new "prod" must not end up encrypted with a key the whole team can use.
    throw new MiljoError(
      `unknown environment "${environment}" (${CONFIG_FILE} has: ${config.environments.join(", ")})`,
      `add it with \`mlj envs add ${environment}\`, using --key to give it its own key`,
    );
  }
  const env = config.raw.environments?.[environment] ?? {};
  const kms = env.kms ?? config.raw.kms;
  if (!kms) throw new MiljoError(`${CONFIG_FILE}: no "kms" for environment "${environment}" and no top-level "kms"`);
  const root = dirname(config.path);
  return {
    project: config.raw.project,
    environment,
    kms,
    file: resolve(root, env.file ?? `.env.${environment}`),
    localOverrides: env.localOverrides && resolve(root, env.localOverrides),
    relay: config.raw.relay,
  };
}

/** Pick the environment from `-f <file>`, `-e <name>`, $MILJO_ENV or the default, in that order. */
export function selectContext(opts: { config?: string; env?: string; file?: string }): Context {
  if (opts.file && opts.env) throw new MiljoError("use either -e <environment> or -f <file>, not both");
  const config = loadConfig(opts.config);
  if (!opts.file) return resolveContext(config, opts.env || process.env.MILJO_ENV || config.defaultEnvironment);

  const path = resolve(opts.file);
  const ctx = config.environments.map((name) => resolveContext(config, name)).find((c) => c.file === path);
  if (ctx) return ctx;
  const guess = /^\.env\.([\w.-]+)$/.exec(basename(path))?.[1];
  throw new MiljoError(
    `${display(path)} is not an environment in ${CONFIG_FILE}`,
    `add it with \`mlj envs add ${guess ?? `<name> -f ${display(path)}`}\``,
  );
}

export function validateKms(kms: unknown, where: string): asserts kms is KmsConfig {
  if (!kms || typeof kms !== "object") throw new MiljoError(`${CONFIG_FILE}: "${where}" must be an object`);
  const k = kms as Record<string, unknown>;
  for (const [field, value] of Object.entries(k)) {
    if (typeof value !== "string") throw new MiljoError(`${CONFIG_FILE}: "${where}.${field}" must be a string`);
  }
  if (k.provider === "aws" || k.provider === "gcp" || k.provider === "azure") {
    if (!k.key) throw new MiljoError(`${CONFIG_FILE}: "${where}.key" is required for provider "${k.provider}"`);
  } else if (k.provider === "command") {
    if (Boolean(k.keyCommand) === Boolean(k.wrapCommand && k.unwrapCommand)) {
      throw new MiljoError(`${CONFIG_FILE}: provider "command" needs either "keyCommand" or both "wrapCommand" and "unwrapCommand" in "${where}"`);
    }
  } else {
    throw new MiljoError(`${CONFIG_FILE}: unknown provider ${JSON.stringify(k.provider)} in "${where}" (expected aws, gcp, azure or command)`);
  }
}
