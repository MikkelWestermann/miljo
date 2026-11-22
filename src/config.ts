import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { basename, dirname, join, relative, resolve } from "node:path";
import { EnvFile } from "./envfile";
import { MiljoError } from "./errors";
import { ENVIRONMENT_RE, PROJECT_RE } from "./names";

export const CONFIG_FILE = "miljo.json";
export const DEFAULT_ENVIRONMENT = "dev";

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
  /**
   * Personal, git-ignored plaintext file (e.g. ".env.local") whose values
   * override this environment's shared values on your machine. Opt-in.
   */
  localOverrides?: string;
}

export interface ConfigFile {
  project?: string;
  /** Default key for every environment that doesn't set its own. */
  kms?: KmsConfig;
  /** Environment used when no -e/-f/MILJO_ENV is given. Defaults to "dev". */
  defaultEnvironment?: string;
  environments?: Record<string, EnvironmentConfig>;
}

export interface Config {
  root: string;
  configPath: string;
  raw: ConfigFile;
  project: string;
  defaultEnvironment: string;
}

/** Everything a command needs to know about the selected project + environment. */
export interface Context {
  root: string;
  configPath: string;
  project: string;
  environment: string;
  kms: KmsConfig;
  /** True when the environment uses the top-level key rather than its own. */
  sharedKey: boolean;
  /** Absolute path of the environment's .env file. */
  file: string;
  /** Absolute path of the personal overrides file, if configured. */
  localOverrides?: string;
}

export function findConfig(from: string): string | undefined {
  let dir = resolve(from);
  for (;;) {
    const candidate = join(dir, CONFIG_FILE);
    if (existsSync(candidate)) return candidate;
    const parent = dirname(dir);
    if (parent === dir) return undefined;
    dir = parent;
  }
}

export function loadConfig(opts: { cwd: string; config?: string }): Config {
  const configPath = opts.config ? resolve(opts.cwd, opts.config) : findConfig(opts.cwd);
  if (!configPath || !existsSync(configPath)) {
    throw new MiljoError(`no ${CONFIG_FILE} found in ${opts.cwd} or any parent directory`, "run `mlj init` to create one");
  }
  let raw: ConfigFile;
  try {
    raw = JSON.parse(readFileSync(configPath, "utf8"));
  } catch (err) {
    throw new MiljoError(`could not parse ${configPath}: ${(err as Error).message}`);
  }
  if (typeof raw.project !== "string" || !PROJECT_RE.test(raw.project)) {
    throw new MiljoError(`${CONFIG_FILE}: "project" must be a name like "acme-web"`);
  }
  const defaultEnvironment = raw.defaultEnvironment ?? DEFAULT_ENVIRONMENT;
  for (const name of [defaultEnvironment, ...Object.keys(raw.environments ?? {})]) checkEnvironmentName(name);
  return { root: dirname(configPath), configPath, raw, project: raw.project, defaultEnvironment };
}

function checkEnvironmentName(name: string): void {
  if (!ENVIRONMENT_RE.test(name)) throw new MiljoError(`invalid environment name "${name}"`);
}

/** Declared environments, default first. */
export function environmentNames(config: Config): string[] {
  return [...new Set([config.defaultEnvironment, ...Object.keys(config.raw.environments ?? {})])];
}

export function environmentFile(config: Config, name: string): string {
  return resolve(config.root, config.raw.environments?.[name]?.file ?? `.env.${name}`);
}

export function resolveContext(config: Config, environment: string): Context {
  checkEnvironmentName(environment);
  const known = environmentNames(config);
  if (!known.includes(environment)) {
    // Refuse instead of silently falling back to the default key: a typo or a
    // new "prod" must not end up encrypted with a key the whole team can use.
    throw new MiljoError(
      `unknown environment "${environment}" (${CONFIG_FILE} has: ${known.join(", ")})`,
      `add it with \`mlj envs add ${environment}\`, using --key to give it its own key`,
    );
  }
  const own = config.raw.environments?.[environment]?.kms;
  const kms = own ?? config.raw.kms;
  if (!kms) throw new MiljoError(`${CONFIG_FILE}: no "kms" for environment "${environment}" and no top-level "kms"`);
  validateKms(kms, own ? `environments.${environment}.kms` : "kms");
  const file = environmentFile(config, environment);
  const overrides = config.raw.environments?.[environment]?.localOverrides;
  if (overrides !== undefined && (typeof overrides !== "string" || !overrides)) {
    throw new MiljoError(`${CONFIG_FILE}: "environments.${environment}.localOverrides" must be a file name like ".env.local"`);
  }
  const localOverrides = overrides ? resolve(config.root, overrides) : undefined;
  if (localOverrides === file) {
    throw new MiljoError(`${CONFIG_FILE}: environment "${environment}" uses ${overrides} both as its shared file and as localOverrides`);
  }
  return {
    root: config.root,
    configPath: config.configPath,
    project: config.project,
    environment,
    kms,
    sharedKey: !own,
    file,
    ...(localOverrides ? { localOverrides } : {}),
  };
}

/**
 * Pick the environment from `-f <file>`, `-e <name>`, $MILJO_ENV or the
 * default, in that order.
 */
export function selectContext(opts: { cwd: string; config?: string; env?: string; file?: string }): Context {
  const config = loadConfig(opts);
  if (opts.file && opts.env) throw new MiljoError("use either -e <environment> or -f <file>, not both");
  if (opts.file) {
    const path = resolve(opts.cwd, opts.file);
    const ctx = resolveContext(config, environmentForFile(config, path));
    if (ctx.file !== path) {
      throw new MiljoError(`${display(path)} says it belongs to "${ctx.environment}", whose file is ${display(ctx.file)}`);
    }
    return ctx;
  }
  return resolveContext(config, opts.env || process.env.MILJO_ENV || config.defaultEnvironment);
}

function environmentForFile(config: Config, path: string): string {
  const match = environmentNames(config).find((name) => environmentFile(config, name) === path);
  if (match) return match;
  const fromHeader = EnvFile.read(path, display(path))?.meta?.environment;
  if (fromHeader) return fromHeader;
  const guess = /^\.env\.([\w.-]+)$/.exec(basename(path))?.[1] ?? "<name>";
  throw new MiljoError(
    `${display(path)} is not an environment in ${CONFIG_FILE}`,
    `add it with \`mlj envs add ${guess}${basename(path) === `.env.${guess}` ? "" : ` -f ${display(path)}`}\``,
  );
}

/** Throws unless `name` can be added as a new environment. */
export function checkNewEnvironment(config: Config, name: string): void {
  checkEnvironmentName(name);
  if (environmentNames(config).includes(name)) throw new MiljoError(`environment "${name}" already exists`);
}

export function addEnvironment(config: Config, name: string, env: EnvironmentConfig): void {
  checkNewEnvironment(config, name);
  if (env.kms) validateKms(env.kms, `environments.${name}.kms`);
  else if (!config.raw.kms) throw new MiljoError(`there is no top-level "kms" to share`, "pass --provider and --key");
  config.raw.environments = { ...config.raw.environments, [name]: env };
  writeFileSync(config.configPath, `${JSON.stringify(config.raw, null, 2)}\n`);
}

export function validateKms(kms: unknown, where = "kms"): asserts kms is KmsConfig {
  if (!kms || typeof kms !== "object") throw new MiljoError(`${CONFIG_FILE}: "${where}" must be an object`);
  const k = kms as Record<string, unknown>;
  for (const field of Object.keys(k)) {
    if (k[field] !== undefined && typeof k[field] !== "string") throw new MiljoError(`${CONFIG_FILE}: "${where}.${field}" must be a string`);
  }
  switch (k.provider) {
    case "aws":
    case "gcp":
    case "azure":
      if (!k.key) throw new MiljoError(`${CONFIG_FILE}: "${where}.key" is required for provider "${k.provider}"`);
      return;
    case "command": {
      const pair = Boolean(k.wrapCommand) && Boolean(k.unwrapCommand);
      if (Boolean(k.keyCommand) === pair) {
        throw new MiljoError(
          `${CONFIG_FILE}: provider "command" needs either "keyCommand" or both "wrapCommand" and "unwrapCommand" in "${where}"`,
        );
      }
      return;
    }
    default:
      throw new MiljoError(
        `${CONFIG_FILE}: unknown provider ${JSON.stringify(k.provider)} in "${where}" (expected aws, gcp, azure or command)`,
      );
  }
}

/** Path relative to the cwd, for messages. */
export function display(path: string): string {
  const rel = relative(process.cwd(), path);
  return rel && !rel.startsWith("..") ? rel : path;
}
