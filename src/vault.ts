import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { basename, dirname } from "node:path";
import { display, type Context, type KmsConfig } from "./config";
import { KEY_BYTES, keyId, newDataKey, open, seal } from "./crypto";
import { parseDotenv } from "./dotenv";
import { ENCRYPTED, EnvFile, isEncrypted, splitEncrypted, type Meta } from "./envfile";
import { gitIgnored } from "./git";
import { MiljoError } from "./errors";
import { warn } from "./ui";
import { configFromIdentity, createProvider, describeKms, kmsIdentity, sameIdentity } from "./providers";

/*
 * Envelope encryption over an environment's .env file: every encrypted value
 * is AES-256-GCM under one data key, and the KMS only wraps that data key
 * (stored in the file's #miljo header). Each value is bound to its project,
 * environment and name, so ciphertext can't be moved between them.
 */

const valueAad = (ctx: Context, name: string) => JSON.stringify(["miljo/v1/value", ctx.project, ctx.environment, name]);

export function readEnvFile(ctx: Context): EnvFile | undefined {
  const file = EnvFile.read(ctx.file, display(ctx.file));
  // The expected identity comes from miljo.json + the CLI, never from the file itself.
  if (file?.meta && (file.meta.project !== ctx.project || file.meta.environment !== ctx.environment)) {
    throw new MiljoError(
      `${display(ctx.file)} belongs to ${file.meta.project}/${file.meta.environment}, but miljo.json selects ${ctx.project}/${ctx.environment}`,
    );
  }
  return file;
}

export function requireEnvFile(ctx: Context): EnvFile {
  const file = readEnvFile(ctx);
  if (!file) {
    throw new MiljoError(
      `no env file for "${ctx.environment}" yet (${display(ctx.file)})`,
      `add values with \`mlj set NAME -e ${ctx.environment}\` or \`mlj import .env.local -e ${ctx.environment}\``,
    );
  }
  return file;
}

/** Write atomically. Warns when a newly encrypted file is git-ignored, since then nobody else gets it. */
export function writeEnvFile(ctx: Context, file: EnvFile, opts: { newlyEncrypted?: boolean } = {}): void {
  mkdirSync(dirname(ctx.file), { recursive: true });
  const tmp = `${ctx.file}.${process.pid}.tmp`;
  writeFileSync(tmp, file.serialize());
  renameSync(tmp, ctx.file);
  if (opts.newlyEncrypted && gitIgnored(ctx.file)) {
    warn(
      `${display(ctx.file)} is ignored by git, so teammates won't get it. ` +
        `If you want to share it, add \`!${basename(ctx.file)}\` to .gitignore (it only contains ciphertext).`,
    );
  }
}

/** A fresh data key, wrapped with the environment's configured KMS. */
async function newMeta(ctx: Context): Promise<{ meta: Meta; key: Buffer }> {
  const key = newDataKey();
  const wrapped = await createProvider(ctx.kms).wrap(key, ctx);
  const meta: Meta = {
    v: 1,
    project: ctx.project,
    environment: ctx.environment,
    kms: kmsIdentity(ctx.kms),
    wrappedKey: wrapped.wrapped,
    ...(wrapped.keyVersion ? { keyVersion: wrapped.keyVersion } : {}),
    keyId: keyId(key),
  };
  return { meta, key };
}

/** Unwrap the data key. One KMS call. */
export async function unlock(ctx: Context, meta: Meta, opts: { rotating?: boolean } = {}): Promise<Buffer> {
  let kms: KmsConfig = ctx.kms;
  let untrusted = false;
  if (!sameIdentity(kmsIdentity(ctx.kms), meta.kms)) {
    // miljo.json now points at another key. Try the key recorded in the file
    // (cloud keys only, never commands) so `mlj rotate` can migrate it.
    if (meta.kms.provider === "command") {
      throw new MiljoError(
        `${display(ctx.file)} was encrypted with a custom command, but miljo.json now uses ${describeKms(ctx.kms)}`,
        "temporarily restore the previous kms config and run `mlj export`, then re-import the values with the new one",
      );
    }
    // Only the key's identity comes from the file; how to authenticate comes from miljo.json.
    kms = configFromIdentity(meta.kms, ctx.kms);
    untrusted = true;
    if (!opts.rotating) {
      warn(
        `${display(ctx.file)} is encrypted with ${describeKms(meta.kms)} but miljo.json says ${describeKms(ctx.kms)}; ` +
          `run \`mlj rotate -e ${ctx.environment}\` to re-encrypt it`,
      );
    }
  }
  const key = await createProvider(kms, { untrusted }).unwrap(
    { wrapped: meta.wrappedKey, keyVersion: meta.keyVersion },
    ctx,
  );
  if (key.length !== KEY_BYTES) throw new MiljoError(`unwrapped data key has the wrong length (${key.length} bytes)`);
  if (meta.keyId && keyId(key) !== meta.keyId) {
    throw new MiljoError(`${display(ctx.file)}: the #miljo header is inconsistent (its keyId does not match its data key)`, "restore the header line from git history");
  }
  return key;
}

/** Encrypted values without a header can't be decrypted, and must not be mixed with values under a new key. */
function requireHeader(ctx: Context, file: EnvFile): void {
  if (!file.meta && [...file.vars().values()].some(isEncrypted)) {
    throw new MiljoError(`${display(ctx.file)} has encrypted values but no #miljo header`, "restore the header line from git history");
  }
}

/** Data key for writing: unwrap the existing one, or create the header for a new/plaintext file. */
export async function dataKey(ctx: Context, file: EnvFile): Promise<{ key: Buffer; created: boolean }> {
  requireHeader(ctx, file);
  if (file.meta) {
    const key = await unlock(ctx, file.meta);
    // Files from before key ids get one, so values written from now on can be checked.
    file.meta.keyId ??= keyId(key);
    return { key, created: false };
  }
  const { meta, key } = await newMeta(ctx);
  file.meta = meta;
  return { key, created: true };
}

export function encryptValue(ctx: Context, key: Buffer, name: string, value: string): string {
  return `${ENCRYPTED}${keyId(key)}:${seal(key, value, valueAad(ctx, name)).toString("base64")}`;
}

function decryptValue(ctx: Context, key: Buffer, name: string, value: string): string {
  try {
    return open(key, Buffer.from(splitEncrypted(value).blob, "base64"), valueAad(ctx, name)).toString("utf8");
  } catch {
    throw new MiljoError(
      `could not decrypt ${name} in ${display(ctx.file)}`,
      "the value was modified, encrypted with another data key (e.g. a bad merge after `mlj rotate`), or copied from another project/environment",
    );
  }
}

/**
 * Values sealed under a different data key than the header's. Git merges a
 * branch that ran `mlj rotate` with one that set values without a conflict
 * when the lines don't touch, so name them instead of failing on the first.
 */
function checkKeyIds(ctx: Context, file: EnvFile): void {
  const expected = file.meta?.keyId;
  if (!expected) return;
  const stale = new Map<string, string[]>();
  for (const [name, value] of file.vars()) {
    const id = isEncrypted(value) ? splitEncrypted(value).keyId : undefined;
    if (id && id !== expected) stale.set(id, [...(stale.get(id) ?? []), name]);
  }
  if (!stale.size) return;
  const names = [...stale.values()].flat();
  throw new MiljoError(
    `${names.join(", ")} in ${display(ctx.file)} ${names.length === 1 ? "was" : "were"} encrypted with data key ${[...stale.keys()].join(", ")}, ` +
      `but the file's header now holds data key ${expected}`,
    "this happens when git merges a branch that ran `mlj rotate` with a branch that set values. " +
      `Set ${names.length === 1 ? "it" : "them"} again with \`mlj set NAME -e ${ctx.environment}\` (the old values are on the other branch)`,
  );
}

/** All values in the file, decrypted. Only calls the KMS if something is encrypted. */
export async function decryptFile(ctx: Context, file: EnvFile, opts: { rotating?: boolean } = {}): Promise<Record<string, string>> {
  const vars = file.vars();
  const encrypted = [...vars.values()].some(isEncrypted);
  requireHeader(ctx, file);
  checkKeyIds(ctx, file);
  const key = encrypted ? await unlock(ctx, file.meta!, opts) : undefined;
  const out: Record<string, string> = {};
  for (const [name, value] of vars) out[name] = isEncrypted(value) ? decryptValue(ctx, key!, name, value) : value;
  return out;
}

export interface LoadedEnv {
  /** Shared values with local overrides applied. */
  values: Record<string, string>;
  /** Names whose value came from the local overrides file. */
  overridden: string[];
}

/** The environment's values, plus the personal overrides file when one is configured and exists. */
export async function loadEnv(ctx: Context): Promise<LoadedEnv> {
  const shared = await decryptFile(ctx, requireEnvFile(ctx));
  const local = readLocalOverrides(ctx);
  return { values: { ...shared, ...local }, overridden: Object.keys(local) };
}

function readLocalOverrides(ctx: Context): Record<string, string> {
  if (!ctx.localOverrides || !existsSync(ctx.localOverrides)) return {};
  // Plaintext and personal: it must never be committed.
  if (gitIgnored(ctx.localOverrides) === false) {
    warn(`${display(ctx.localOverrides)} holds personal plaintext overrides but is not git-ignored; add it to .gitignore`);
  }
  return parseDotenv(readFileSync(ctx.localOverrides, "utf8"));
}

/** Re-encrypt everything with a new data key wrapped by the configured KMS. Plaintext values stay plaintext. */
export async function rotateFile(ctx: Context, file: EnvFile): Promise<number> {
  const values = await decryptFile(ctx, file, { rotating: true });
  const { meta, key } = await newMeta(ctx);
  let count = 0;
  for (const [name, value] of file.vars()) {
    if (!isEncrypted(value)) continue;
    file.set(name, encryptValue(ctx, key, name, values[name]!));
    count++;
  }
  file.meta = meta;
  return count;
}
