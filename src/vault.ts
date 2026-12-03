import { randomBytes } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { basename } from "node:path";
import type { Context, KmsConfig } from "./config";
import { decryptValue, encryptValue, keyId } from "./crypto";
import { isEncrypted, parseDotenv, requireEnvFile, type EnvFile, type Meta } from "./envfile";
import { MiljoError } from "./errors";
import { pairedKey, pairThisMachine } from "./pairing";
import { createProvider, describeKms, kmsIdentity } from "./providers";
import { gitIgnored } from "./shell";
import { display, warn } from "./ui";

/*
 * Envelope encryption over an environment's .env file: every encrypted value
 * is AES-256-GCM under one data key, and the KMS only wraps that data key
 * (stored in the file's #miljo header).
 */

/**
 * The file's data key, from the first of these that works:
 *  1. a key this machine was given with `mlj grant`;
 *  2. the KMS, with whatever cloud login this machine has;
 *  3. with `pair`, pairing: print the `mlj grant` command to run on a machine
 *     with access and, in a terminal, wait for it.
 */
export async function unlock(ctx: Context, file: EnvFile, pair = true): Promise<Buffer> {
  const paired = await pairedKey(ctx, file);
  if (paired) return paired;
  try {
    return await unwrapWithKms(ctx, file.meta!);
  } catch (err) {
    if (!(err instanceof MiljoError)) throw err;
    if (pair && ctx.relay && !process.env.CI) return pairThisMachine(ctx, file, ctx.relay, err);
    throw new MiljoError(err.message, `${err.hint ? `${err.hint}; ` : ""}or, without KMS access here, pair this machine: \`mlj pair -e ${ctx.environment}\``);
  }
}

async function unwrapWithKms(ctx: Context, meta: Meta): Promise<Buffer> {
  let kms = ctx.kms;
  const configured = kmsIdentity(ctx.kms);
  const moved = configured.provider !== meta.kms.provider || configured.key !== meta.kms.key || configured.region !== meta.kms.region;
  if (moved) {
    // miljo.json now points at another key. Unlock with the key the file
    // records (cloud keys only, never commands) until `mlj rotate` moves it.
    if (meta.kms.provider === "command") {
      throw new MiljoError(
        `${display(ctx.file)} was encrypted with a custom command, but miljo.json now uses ${describeKms(ctx.kms)}`,
        "temporarily restore the previous kms config and run `mlj export`, then re-import the values with the new one",
      );
    }
    warn(
      `${display(ctx.file)} is encrypted with ${describeKms(meta.kms)} but miljo.json says ${describeKms(ctx.kms)}; ` +
        `\`mlj rotate -e ${ctx.environment}\` re-encrypts it with the new key`,
    );
    // Only the key comes from the file; credentials, profiles and endpoints still come from miljo.json.
    kms = (meta.kms.provider === ctx.kms.provider ? { ...ctx.kms, ...meta.kms } : meta.kms) as KmsConfig;
  }
  const key = await createProvider(kms, moved).unwrap({ wrapped: meta.wrappedKey, keyVersion: meta.keyVersion }, ctx);
  if (keyId(key) !== meta.keyId) {
    throw new MiljoError(`${display(ctx.file)}: the #miljo header is inconsistent (its keyId does not match its data key)`, "restore the header line from git history");
  }
  return key;
}

/** A fresh data key, wrapped with the environment's configured KMS. */
async function newDataKey(ctx: Context): Promise<{ meta: Meta; key: Buffer }> {
  const key = randomBytes(32);
  const { wrapped, keyVersion } = await createProvider(ctx.kms).wrap(key, ctx);
  return { key, meta: { v: 1, project: ctx.project, environment: ctx.environment, kms: kmsIdentity(ctx.kms), wrappedKey: wrapped, keyVersion, keyId: keyId(key) } };
}

/** The data key to encrypt with: the file's own, or a new one if the file has no header yet. */
export async function dataKey(ctx: Context, file: EnvFile): Promise<Buffer> {
  if (file.meta) return unlock(ctx, file);
  const { meta, key } = await newDataKey(ctx);
  file.meta = meta;
  if (gitIgnored(ctx.file)) {
    warn(
      `${display(ctx.file)} is ignored by git, so teammates won't get it. ` +
        `If you want to share it, add \`!${basename(ctx.file)}\` to .gitignore (it only contains ciphertext).`,
    );
  }
  return key;
}

/** All values in the file, decrypted. Only calls the KMS if something is encrypted. */
export async function decryptFile(ctx: Context, file: EnvFile): Promise<Record<string, string>> {
  const vars = [...file.vars()];
  const encrypted = vars.filter(([, value]) => isEncrypted(value));
  if (encrypted.length === 0) return Object.fromEntries(vars);

  // Git merges a branch that ran `mlj rotate` with one that set values without
  // a conflict when the lines don't touch, so name every stale value up front.
  const stale = encrypted.filter(([, value]) => value.split(":")[1] !== file.meta!.keyId);
  if (stale.length) {
    const names = stale.map(([name]) => name);
    const ids = [...new Set(stale.map(([, value]) => value.split(":")[1]))];
    throw new MiljoError(
      `${names.join(", ")} in ${display(ctx.file)} ${names.length === 1 ? "was" : "were"} encrypted with data key ${ids.join(", ")}, ` +
        `but the file's header now holds data key ${file.meta!.keyId}`,
      "this happens when git merges a branch that ran `mlj rotate` with a branch that set values. " +
        `Set ${names.length === 1 ? "it" : "them"} again with \`mlj set NAME -e ${ctx.environment}\` (the old values are on the other branch)`,
    );
  }

  const key = await unlock(ctx, file);
  const out: Record<string, string> = {};
  for (const [name, value] of vars) {
    try {
      out[name] = isEncrypted(value) ? decryptValue(ctx, key, name, value) : value;
    } catch {
      throw new MiljoError(
        `could not decrypt ${name} in ${display(ctx.file)}`,
        "the value was modified, encrypted with another data key (e.g. a bad merge after `mlj rotate`), or copied from another project/environment",
      );
    }
  }
  return out;
}

/** The environment's values, with the personal overrides file (when configured and present) on top. */
export async function loadEnv(ctx: Context): Promise<{ values: Record<string, string>; overridden: string[] }> {
  const shared = await decryptFile(ctx, requireEnvFile(ctx));
  if (!ctx.localOverrides || !existsSync(ctx.localOverrides)) return { values: shared, overridden: [] };
  // Plaintext and personal: it must never be committed.
  if (gitIgnored(ctx.localOverrides) === false) {
    warn(`${display(ctx.localOverrides)} holds personal plaintext overrides but is not git-ignored; add it to .gitignore`);
  }
  const local = parseDotenv(readFileSync(ctx.localOverrides, "utf8"));
  return { values: { ...shared, ...local }, overridden: Object.keys(local) };
}

/** Re-encrypt everything with a new data key wrapped by the configured KMS. Plaintext values stay plaintext. Returns how many were re-encrypted. */
export async function rotateFile(ctx: Context, file: EnvFile): Promise<number> {
  const values = await decryptFile(ctx, file);
  const { meta, key } = await newDataKey(ctx);
  const encrypted = [...file.vars()].filter(([, value]) => isEncrypted(value));
  for (const [name] of encrypted) file.set(name, encryptValue(ctx, key, name, values[name]!));
  file.meta = meta;
  return encrypted.length;
}
