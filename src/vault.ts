import { randomBytes } from "node:crypto";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { isatty } from "node:tty";
import type { CommandKms, Context, KmsConfig } from "./config";
import { decryptValue, encryptValue, keyId } from "./crypto";
import { EnvFile, fileFlag, isEncrypted, parseDotenv, requireEnvFile, type Meta } from "./envfile";
import { MiljoError } from "./errors";
import { pairedKey, pairThisMachine } from "./pairing";
import { createProvider, describeKms, kmsIdentity, type KmsIdentity } from "./providers";
import { formatArgv, gitIgnored } from "./shell";
import { display, terminalAsker, warn } from "./ui";

/*
 * Envelope encryption over a .env file: every encrypted value is AES-256-GCM
 * under one data key, and the KMS only wraps that data key (stored in the
 * file's #miljo header, with which key wrapped it). Each value is bound to the
 * project, the file's name and the variable, so ciphertext can't be moved
 * between them.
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
    const pairHint = ctx.relay
      ? `or, without KMS access here, pair this machine: \`mlj pair${fileFlag(ctx)}\``
      : "or, without KMS access here, pair this machine with `mlj pair` (needs a relay)";
    throw new MiljoError(err.message, err.hint ? `${err.hint}; ${pairHint}` : pairHint);
  }
}

/**
 * The key to use for a file sealed with `id`: the key its header names, with
 * your settings for that provider (profile, endpoint, token command) when you
 * gave any. A custom command never comes from the file, only from you.
 * `untrusted` means the key itself came from the file.
 */
function keyFor(ctx: Context, id: KmsIdentity): { kms: KmsConfig; untrusted: boolean } {
  const mine = ctx.kms;
  if (id.provider === "command") {
    if (mine?.provider !== "command") {
      throw new MiljoError(
        `${display(ctx.file)} is encrypted with a custom key command`,
        `give the command with $MILJO_KEY_COMMAND, --provider command --key "<command>", or "kms" in miljo.json`,
      );
    }
    return { kms: mine, untrusted: false };
  }
  if (mine?.provider === id.provider) {
    const { key: _, ...settings } = mine as Exclude<KmsConfig, CommandKms>;
    return { kms: { ...settings, ...id } as KmsConfig, untrusted: mine.key !== id.key };
  }
  return { kms: id as KmsConfig, untrusted: true };
}

/** Encrypted env files next to `file`, for offering their key when creating a new one. */
function siblings(file: string): { path: string; meta: Meta }[] {
  const dir = dirname(file);
  if (!existsSync(dir)) return [];
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    if (!name.startsWith(".env") || path === file) return [];
    try {
      const meta = EnvFile.parse(readFileSync(path, "utf8"), name).meta;
      return meta ? [{ path, meta }] : [];
    } catch {
      return [];
    }
  });
}

/** The key for a file that has none yet: yours (flags, $MILJO_KEY_COMMAND, miljo.json), or, if you agree, a neighbour's. */
async function keyForNewFile(ctx: Context): Promise<{ kms: KmsConfig; untrusted: boolean }> {
  if (ctx.kms) return { kms: ctx.kms, untrusted: false };
  const others = siblings(ctx.file).filter((s) => s.meta.kms.provider !== "command");
  if (others.length && isatty(0) && isatty(2)) {
    const asker = terminalAsker();
    try {
      for (const other of others) {
        if (await asker.confirm(`${display(ctx.file)} is new. Encrypt it with the same key as ${display(other.path)} (${describeKms(other.meta.kms)})?`, true)) {
          return keyFor(ctx, other.meta.kms);
        }
      }
    } finally {
      asker.close();
    }
  }
  const [other] = others;
  throw new MiljoError(
    `${display(ctx.file)} is new, so it needs a key: pass --provider and --key, or set "kms" in miljo.json`,
    other ? `e.g. the same key as ${display(other.path)}: ${formatArgv(["--provider", other.meta.kms.provider, "--key", other.meta.kms.key!])}` : "run `mlj init` to set one up",
  );
}

async function unwrapWithKms(ctx: Context, meta: Meta): Promise<Buffer> {
  const { kms, untrusted } = keyFor(ctx, meta.kms);
  const key = await createProvider(kms, untrusted).unwrap({ wrapped: meta.wrappedKey, keyVersion: meta.keyVersion }, ctx);
  if (keyId(key) !== meta.keyId) {
    throw new MiljoError(`${display(ctx.file)}: the #miljo header is inconsistent (its keyId does not match its data key)`, "restore the header line from git history");
  }
  return key;
}

/** A fresh data key, wrapped with `kms`. */
async function newDataKey(ctx: Context, { kms, untrusted }: { kms: KmsConfig; untrusted: boolean }): Promise<{ meta: Meta; key: Buffer }> {
  const key = randomBytes(32);
  const { wrapped, keyVersion } = await createProvider(kms, untrusted).wrap(key, ctx);
  return { key, meta: { v: 1, project: ctx.project, name: ctx.name, kms: kmsIdentity(kms), wrappedKey: wrapped, keyVersion, keyId: keyId(key) } };
}

/** The data key to encrypt with: the file's own, or a new one if the file has no header yet. */
export async function dataKey(ctx: Context, file: EnvFile): Promise<Buffer> {
  if (file.meta) return unlock(ctx, file);
  const { meta, key } = await newDataKey(ctx, await keyForNewFile(ctx));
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
        `Set ${names.length === 1 ? "it" : "them"} again with \`mlj set NAME${fileFlag(ctx)}\` (the old values are on the other branch)`,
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
        "the value was modified, encrypted with another data key (e.g. a bad merge after `mlj rotate`), or copied from another file or project",
      );
    }
  }
  return out;
}

/** The file's values, with the personal overrides file (when set and present) on top. */
export async function loadEnv(ctx: Context): Promise<{ values: Record<string, string>; overridden: string[] }> {
  const shared = await decryptFile(ctx, requireEnvFile(ctx));
  if (!ctx.local || !existsSync(ctx.local)) return { values: shared, overridden: [] };
  // Plaintext and personal: it must never be committed.
  if (gitIgnored(ctx.local) === false) {
    warn(`${display(ctx.local)} holds personal plaintext overrides but is not git-ignored; add it to .gitignore`);
  }
  const local = parseDotenv(readFileSync(ctx.local, "utf8"));
  return { values: { ...shared, ...local }, overridden: Object.keys(local) };
}

/**
 * Re-encrypt everything with a new data key, wrapped with the file's own key,
 * or with `kms` to move it to another key. Plaintext values stay plaintext.
 * Returns how many were re-encrypted.
 */
export async function rotateFile(ctx: Context, file: EnvFile, kms?: KmsConfig): Promise<number> {
  const values = await decryptFile(ctx, file);
  const { meta, key } = await newDataKey(ctx, kms ? { kms, untrusted: false } : keyFor(ctx, file.meta!.kms));
  const encrypted = [...file.vars()].filter(([, value]) => isEncrypted(value));
  for (const [name] of encrypted) file.set(name, encryptValue(ctx, key, name, values[name]!));
  file.meta = meta;
  return encrypted.length;
}
