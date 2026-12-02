import { randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { isatty } from "node:tty";
import { DEFAULT_FILE, type Context, type KmsConfig } from "./config";
import { keyId, open, seal } from "./crypto";
import { parseDotenv } from "./dotenv";
import { EnvFile, isEncrypted, type Meta } from "./envfile";
import { MiljoError } from "./errors";
import { pendingPairings, storedKey } from "./machine";
import { collectGrant, DEFAULT_RELAY, printGrantInstructions, startPairing, waitForGrant } from "./pairing";
import { createProvider, describeKms, kmsIdentity, type KmsIdentity } from "./providers";
import { formatArgv, gitIgnored } from "./shell";
import { dim, display, style, terminalAsker, warn } from "./ui";

/*
 * Envelope encryption over a .env file: every encrypted value is AES-256-GCM
 * under one data key, and the KMS only wraps that data key (stored in the
 * file's #miljo header, with which key wrapped it). Each value is bound to the
 * project, the file's name and the variable, so ciphertext can't be moved
 * between them.
 */

const valueAad = (ctx: Context, variable: string) => JSON.stringify(["miljo/v1/value", ctx.project, ctx.name, variable]);

/** ` -f <file>` when the file isn't the default, for commands suggested in messages. */
export function fileFlag(ctx: Context): string {
  return ctx.file === join(ctx.root, DEFAULT_FILE) ? "" : ` -f ${display(ctx.file)}`;
}

export function readEnvFile(ctx: Context): EnvFile | undefined {
  if (!existsSync(ctx.file)) return undefined;
  return EnvFile.parse(readFileSync(ctx.file, "utf8"), display(ctx.file));
}

export function requireEnvFile(ctx: Context): EnvFile {
  const file = readEnvFile(ctx);
  if (!file) {
    throw new MiljoError(
      `${display(ctx.file)} doesn't exist yet`,
      `add values with \`mlj set NAME${fileFlag(ctx)}\` or \`mlj import .env.local${fileFlag(ctx)}\`, or pick another file with -f`,
    );
  }
  return file;
}

export function writeEnvFile(ctx: Context, file: EnvFile): void {
  mkdirSync(dirname(ctx.file), { recursive: true });
  writeFileSync(ctx.file, file.serialize());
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
    const { key: _, ...settings } = mine as Exclude<KmsConfig, { provider: "command" }>;
    return { kms: { ...settings, ...id } as KmsConfig, untrusted: mine.key !== id.key };
  }
  return { kms: id as KmsConfig, untrusted: true };
}

/** Encrypted env files next to `file`, for offering their key when creating a new one. */
function siblings(file: string): { path: string; meta: Meta }[] {
  const dir = dirname(file);
  const out: { path: string; meta: Meta }[] = [];
  for (const name of readdirSync(dir)) {
    const path = join(dir, name);
    if (!name.startsWith(".env") || path === file) continue;
    try {
      const meta = EnvFile.parse(readFileSync(path, "utf8"), name).meta;
      if (meta) out.push({ path, meta });
    } catch {}
  }
  return out;
}

/** The key for a file that has none yet: yours (flags, $MILJO_KEY_COMMAND, miljo.json), or, if you agree, a neighbour's. */
async function keyForNewFile(ctx: Context): Promise<{ kms: KmsConfig; untrusted: boolean }> {
  if (ctx.kms) return { kms: ctx.kms, untrusted: false };
  const others = siblings(ctx.file).filter((s) => s.meta.kms.provider !== "command");
  const hint = others.length
    ? `e.g. the same key as ${display(others[0]!.path)}: ${formatArgv(["--provider", others[0]!.meta.kms.provider, "--key", others[0]!.meta.kms.key!])}`
    : "run `mlj init` to set one up";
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
  throw new MiljoError(`${display(ctx.file)} is new, so it needs a key: pass --provider and --key, or set "kms" in miljo.json`, hint);
}

/** A fresh data key, wrapped with `kms`. */
async function newMeta(ctx: Context, key: { kms: KmsConfig; untrusted: boolean }): Promise<{ meta: Meta; key: Buffer }> {
  const dataKey = randomBytes(32);
  const { wrapped, keyVersion } = await createProvider(key.kms, key.untrusted).wrap(dataKey, ctx);
  const meta: Meta = { v: 1, project: ctx.project, name: ctx.name, kms: kmsIdentity(key.kms), wrappedKey: wrapped, keyVersion, keyId: keyId(dataKey) };
  return { meta, key: dataKey };
}

/** The relay for pairing: --relay, $MILJO_RELAY, "relay" in miljo.json, then miljo's default. */
export function relayFor(ctx: Context): string | undefined {
  return ctx.relay || DEFAULT_RELAY;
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
  const paired = storedKey(ctx.project, ctx.name, meta.keyId) ?? (await collectPending(ctx, meta));
  if (paired) return paired;
  try {
    return await unwrapWithKms(ctx, meta);
  } catch (err) {
    if (!(err instanceof MiljoError)) throw err;
    const relay = relayFor(ctx);
    if (!opts.pair || !relay || process.env.CI) {
      const pairHint = relay
        ? `or, without KMS access here, pair this machine: \`mlj pair${fileFlag(ctx)}\``
        : "or, without KMS access here, pair this machine with `mlj pair` (needs a relay)";
      throw new MiljoError(err.message, err.hint ? `${err.hint}; ${pairHint}` : pairHint);
    }
    return pairThisMachine(ctx, meta, relay, err);
  }
}

/** After the KMS refused: show the `mlj grant` command (reusing a pairing that's still waiting) and, in a terminal, wait. */
async function pairThisMachine(ctx: Context, meta: Meta, relay: string, cause: MiljoError): Promise<Buffer> {
  const pending =
    pendingPairings(ctx.project, ctx.name).find((p) => p.keyId === meta.keyId) ??
    startPairing({ project: ctx.project, name: ctx.name, file: pairingPath(ctx), keyId: meta.keyId, relay }).pending;
  process.stderr.write(`${style("33", "miljo:")} this machine can't decrypt ${display(ctx.file)} yet\n`);
  process.stderr.write(`  ${dim(cause.message.split("\n")[0]!)}\n`);
  printGrantInstructions(pending);
  if (!isatty(0) || !isatty(2)) {
    throw new MiljoError(
      `waiting for access to ${display(ctx.file)}`,
      "run the `mlj grant` command above on a machine with access, then run this again",
    );
  }
  const key = await waitForGrant(pending, (k) => verifyDataKey(ctx, readEnvFile(ctx)!, k));
  process.stderr.write(`${style("32", "✔")} paired: this machine can now decrypt ${display(ctx.file)}\n`);
  return key;
}

/** The file's path relative to the project root, so `mlj grant` on another machine finds the same file. */
export function pairingPath(ctx: Context): string {
  const rel = ctx.file.startsWith(`${ctx.root}/`) ? ctx.file.slice(ctx.root.length + 1) : basename(ctx.file);
  return rel.replace(/\\/g, "/");
}

/** Pick up a grant for a pairing started on this machine, if one has arrived. */
async function collectPending(ctx: Context, meta: Meta): Promise<Buffer | undefined> {
  for (const pending of pendingPairings(ctx.project, ctx.name)) {
    if (pending.keyId !== meta.keyId) continue;
    try {
      const key = await collectGrant(pending, (k) => verifyDataKey(ctx, readEnvFile(ctx)!, k));
      if (key) {
        process.stderr.write(`${display(ctx.file)}: this machine is now paired for it\n`);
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
 * opens every value encrypted under it (AES-GCM authenticates each one, so a planted key fails).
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
  const { kms, untrusted } = keyFor(ctx, meta.kms);
  const key = await createProvider(kms, untrusted).unwrap({ wrapped: meta.wrappedKey, keyVersion: meta.keyVersion }, ctx);
  if (keyId(key) !== meta.keyId) {
    throw new MiljoError(`${display(ctx.file)}: the #miljo header is inconsistent (its keyId does not match its data key)`, "restore the header line from git history");
  }
  return key;
}

/** The data key to encrypt with: the file's own, or a new one if the file has no header yet. */
export async function dataKey(ctx: Context, file: EnvFile): Promise<Buffer> {
  if (file.meta) return unlock(ctx, file.meta);
  const { meta, key } = await newMeta(ctx, await keyForNewFile(ctx));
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
        `Set ${names.length === 1 ? "it" : "them"} again with \`mlj set NAME${fileFlag(ctx)}\` (the old values are on the other branch)`,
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
 */
export async function rotateFile(ctx: Context, file: EnvFile, kms?: KmsConfig): Promise<number> {
  const values = await decryptFile(ctx, file);
  const { meta, key } = await newMeta(ctx, kms ? { kms, untrusted: false } : keyFor(ctx, file.meta!.kms));
  const encrypted = [...file.vars()].filter(([, value]) => isEncrypted(value));
  for (const [name] of encrypted) file.set(name, encryptValue(ctx, key, name, values[name]!));
  file.meta = meta;
  return encrypted.length;
}
