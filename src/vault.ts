import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { basename, dirname } from "node:path";
import { display, type Context, type KmsConfig } from "./config";
import { KEY_BYTES, newDataKey, open, seal } from "./crypto";
import { parseDotenv } from "./dotenv";
import { ENCRYPTED, EnvFile, isEncrypted, type Meta } from "./envfile";
import { gitIgnored } from "./git";
import { MiljoError } from "./errors";
import { warn } from "./ui";
import { createProvider, describeKms, kmsIdentity, sameIdentity } from "./providers";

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
    kms = meta.kms as KmsConfig;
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
  return key;
}

/** Data key for writing: unwrap the existing one, or create the header for a new/plaintext file. */
export async function dataKey(ctx: Context, file: EnvFile): Promise<{ key: Buffer; created: boolean }> {
  if (file.meta) return { key: await unlock(ctx, file.meta), created: false };
  const { meta, key } = await newMeta(ctx);
  file.meta = meta;
  return { key, created: true };
}

export function encryptValue(ctx: Context, key: Buffer, name: string, value: string): string {
  return ENCRYPTED + seal(key, value, valueAad(ctx, name)).toString("base64");
}

function decryptValue(ctx: Context, key: Buffer, name: string, value: string): string {
  try {
    return open(key, Buffer.from(value.slice(ENCRYPTED.length), "base64"), valueAad(ctx, name)).toString("utf8");
  } catch {
    throw new MiljoError(
      `could not decrypt ${name} in ${display(ctx.file)}`,
      "the value was modified, encrypted with another data key (e.g. a bad merge after `mlj rotate`), or copied from another project/environment",
    );
  }
}

/** All values in the file, decrypted. Only calls the KMS if something is encrypted. */
export async function decryptFile(ctx: Context, file: EnvFile, opts: { rotating?: boolean } = {}): Promise<Record<string, string>> {
  const vars = file.vars();
  const encrypted = [...vars.values()].some(isEncrypted);
  if (encrypted && !file.meta) {
    throw new MiljoError(`${display(ctx.file)} has encrypted values but no #miljo header`, "restore the header line from git history");
  }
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
