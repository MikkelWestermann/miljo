import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { basename, dirname } from "node:path";
import type { Context, KmsConfig } from "./config";
import { keyId, open, seal } from "./crypto";
import { parseDotenv } from "./dotenv";
import { EnvFile, isEncrypted, type Meta } from "./envfile";
import { MiljoError } from "./errors";
import { pendingPairings, storedKey } from "./machine";
import { collectGrant, DEFAULT_RELAY, printGrantInstructions, startPairing, waitForGrant } from "./pairing";
import { createProvider, describeKms, kmsIdentity } from "./providers";
import { gitIgnored } from "./shell";
import { isatty } from "node:tty";
import { dim, display, style, warn } from "./ui";

/*
 * Envelope encryption over an environment's .env file: every encrypted value
 * is AES-256-GCM under one data key, and the KMS only wraps that data key
 * (stored in the file's #miljo header). Each value is bound to its project,
 * environment and name, so ciphertext can't be moved between them.
 */

const valueAad = (ctx: Context, name: string) => JSON.stringify(["miljo/v1/value", ctx.project, ctx.environment, name]);

export function readEnvFile(ctx: Context): EnvFile | undefined {
  if (!existsSync(ctx.file)) return undefined;
  const file = EnvFile.parse(readFileSync(ctx.file, "utf8"), display(ctx.file));
  // The expected identity comes from miljo.json + the CLI, never from the file itself.
  if (file.meta && (file.meta.project !== ctx.project || file.meta.environment !== ctx.environment)) {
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

export function writeEnvFile(ctx: Context, file: EnvFile): void {
  mkdirSync(dirname(ctx.file), { recursive: true });
  writeFileSync(ctx.file, file.serialize());
}

/** A fresh data key, wrapped with the environment's configured KMS. */
async function newMeta(ctx: Context): Promise<{ meta: Meta; key: Buffer }> {
  const key = randomBytes(32);
  const { wrapped, keyVersion } = await createProvider(ctx.kms).wrap(key, ctx);
  const meta: Meta = { v: 1, project: ctx.project, environment: ctx.environment, kms: kmsIdentity(ctx.kms), wrappedKey: wrapped, keyVersion, keyId: keyId(key) };
  return { meta, key };
}

/** The relay for pairing: an explicit one, then $MILJO_RELAY, then "relay" in miljo.json, then miljo's default. */
export function relayFor(ctx: Context, override?: string): string | undefined {
  return override || process.env.MILJO_RELAY || ctx.relay || DEFAULT_RELAY;
}

/**
 * The file's data key, from the first of these that works:
 *  1. a key this machine was given earlier (`mlj grant`), stored locally;
 *  2. a grant that has just arrived for a pairing this machine started;
 *  3. the KMS, with whatever cloud login this machine has;
 *  4. with `pair`, pairing: print the `mlj grant` command to run on a machine
 *     with access and, in a terminal, wait for it.
 */
export async function unlock(ctx: Context, meta: Meta, opts: { pair?: boolean } = { pair: true }): Promise<Buffer> {
  const paired = storedKey(ctx.project, ctx.environment, meta.keyId) ?? (await collectPending(ctx, meta));
  if (paired) return paired;
  try {
    return await unwrapWithKms(ctx, meta);
  } catch (err) {
    if (!(err instanceof MiljoError)) throw err;
    const relay = relayFor(ctx);
    if (!opts.pair || !relay || process.env.CI) {
      const pairHint = relay
        ? `or, without KMS access here, pair this machine: \`mlj pair -e ${ctx.environment}\``
        : "or, without KMS access here, pair this machine with `mlj pair` (needs a relay)";
      throw new MiljoError(err.message, err.hint ? `${err.hint}; ${pairHint}` : pairHint);
    }
    return pairThisMachine(ctx, meta, relay, err);
  }
}

/** After the KMS refused: show the `mlj grant` command (reusing a pairing that's still waiting) and, in a terminal, wait. */
async function pairThisMachine(ctx: Context, meta: Meta, relay: string, cause: MiljoError): Promise<Buffer> {
  const pending =
    pendingPairings(ctx.project, ctx.environment).find((p) => p.keyId === meta.keyId) ??
    startPairing({ project: ctx.project, environment: ctx.environment, keyId: meta.keyId, relay }).pending;
  process.stderr.write(`${style("33", "miljo:")} this machine can't decrypt ${ctx.project}/${ctx.environment} yet\n`);
  process.stderr.write(`  ${dim(cause.message.split("\n")[0]!)}\n`);
  printGrantInstructions(pending);
  if (!isatty(0) || !isatty(2)) {
    throw new MiljoError(
      `waiting for access to ${ctx.project}/${ctx.environment}`,
      "run the `mlj grant` command above on a machine with access, then run this again",
    );
  }
  const key = await waitForGrant(pending, (k) => verifyDataKey(ctx, readEnvFile(ctx)!, k));
  process.stderr.write(`${style("32", "✔")} paired: this machine can now decrypt ${ctx.project}/${ctx.environment}\n`);
  return key;
}

/** Pick up a grant for a pairing started on this machine, if one has arrived. */
async function collectPending(ctx: Context, meta: Meta): Promise<Buffer | undefined> {
  for (const pending of pendingPairings(ctx.project, ctx.environment)) {
    if (pending.keyId !== meta.keyId) continue;
    try {
      const key = await collectGrant(pending, (k) => verifyDataKey(ctx, readEnvFile(ctx)!, k));
      if (key) {
        process.stderr.write(`${display(ctx.file)}: this machine is now paired for ${ctx.project}/${ctx.environment}\n`);
        return key;
      }
    } catch (err) {
      warn((err as Error).message);
    }
  }
  return undefined;
}

/**
 * Throws unless `key` is the data key of `file`: its fingerprint matches and it
 * opens every encrypted value (AES-GCM authenticates each one, so a planted key fails).
 */
export function verifyDataKey(ctx: Context, file: EnvFile, key: Buffer): void {
  if (!file.meta || keyId(key) !== file.meta.keyId) throw new MiljoError(`the received key isn't the data key of ${display(ctx.file)}`);
  const encrypted = [...file.vars()].filter(([, value]) => isEncrypted(value) && value.split(":")[1] === file.meta!.keyId);
  if (encrypted.length === 0) throw new MiljoError(`${display(ctx.file)} has no encrypted values to check a key against`);
  for (const [name, value] of encrypted) {
    try {
      open(key, Buffer.from(value.split(":")[2]!, "base64"), valueAad(ctx, name));
    } catch {
      throw new MiljoError(`the received key doesn't decrypt ${name} in ${display(ctx.file)}`, "run `mlj pair` again");
    }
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

/** The data key to encrypt with: the file's own, or a new one if the file has no header yet. */
export async function dataKey(ctx: Context, file: EnvFile): Promise<Buffer> {
  if (file.meta) return unlock(ctx, file.meta);
  const { meta, key } = await newMeta(ctx);
  file.meta = meta;
  if (gitIgnored(ctx.file)) {
    warn(
      `${display(ctx.file)} is ignored by git, so teammates won't get it. ` +
        `If you want to share it, add \`!${basename(ctx.file)}\` to .gitignore (it only contains ciphertext).`,
    );
  }
  return key;
}

export function encryptValue(ctx: Context, key: Buffer, name: string, value: string): string {
  return `encrypted:${keyId(key)}:${seal(key, value, valueAad(ctx, name)).toString("base64")}`;
}

/** All values in the file, decrypted. Only calls the KMS if something is encrypted. */
export async function decryptFile(ctx: Context, file: EnvFile): Promise<Record<string, string>> {
  const vars = [...file.vars()];
  if (!file.meta) return Object.fromEntries(vars); // EnvFile.parse guarantees nothing is encrypted then

  // Git merges a branch that ran `mlj rotate` with one that set values without
  // a conflict when the lines don't touch, so name every stale value up front.
  const expected = file.meta.keyId;
  const stale = vars.filter(([, value]) => isEncrypted(value) && value.split(":")[1] !== expected);
  if (stale.length) {
    const names = stale.map(([name]) => name);
    const ids = [...new Set(stale.map(([, value]) => value.split(":")[1]))];
    throw new MiljoError(
      `${names.join(", ")} in ${display(ctx.file)} ${names.length === 1 ? "was" : "were"} encrypted with data key ${ids.join(", ")}, ` +
        `but the file's header now holds data key ${expected}`,
      "this happens when git merges a branch that ran `mlj rotate` with a branch that set values. " +
        `Set ${names.length === 1 ? "it" : "them"} again with \`mlj set NAME -e ${ctx.environment}\` (the old values are on the other branch)`,
    );
  }

  const key = vars.some(([, value]) => isEncrypted(value)) ? await unlock(ctx, file.meta) : undefined;
  const out: Record<string, string> = {};
  for (const [name, value] of vars) {
    if (!isEncrypted(value)) {
      out[name] = value;
      continue;
    }
    try {
      out[name] = open(key!, Buffer.from(value.split(":")[2]!, "base64"), valueAad(ctx, name)).toString("utf8");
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

/** Re-encrypt everything with a new data key wrapped by the configured KMS. Plaintext values stay plaintext. */
export async function rotateFile(ctx: Context, file: EnvFile): Promise<number> {
  const values = await decryptFile(ctx, file);
  const { meta, key } = await newMeta(ctx);
  const encrypted = [...file.vars()].filter(([, value]) => isEncrypted(value));
  for (const [name] of encrypted) file.set(name, encryptValue(ctx, key, name, values[name]!));
  file.meta = meta;
  return encrypted.length;
}
