import { createHash, createPrivateKey, createPublicKey, diffieHellman, generateKeyPairSync, hkdfSync, randomBytes, type KeyObject } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir, hostname } from "node:os";
import { basename, dirname, isAbsolute, join, relative } from "node:path";
import { isatty } from "node:tty";
import type { Context } from "./config";
import { decryptValue, open, seal } from "./crypto";
import { isEncrypted, type EnvFile } from "./envfile";
import { MiljoError } from "./errors";
import { dim, display, style, warn } from "./ui";

/*
 * Pairing hands an env file's data key to another machine (a VPS, an agent
 * sandbox) through a relay, without git and without giving that machine any
 * cloud credentials.
 *
 *   box     `mlj pair`   makes a throwaway X25519 keypair and a mailbox, and
 *                        prints a code holding the public key and mailbox id.
 *   laptop  `mlj grant`  unlocks the data key with its own KMS access, seals it
 *                        to the box's public key and drops it in the mailbox.
 *   box     (next run)   collects it, checks it against the env file, stores it.
 *
 * The relay only ever sees a sealed blob. It can't substitute its own public
 * key (the laptop takes it from the code the user pasted), and it can't read
 * the mailbox: the id is a hash of a token only the box knows. Anyone who sees
 * the code could drop a fake key in the mailbox, which is why the box only
 * accepts a key that decrypts the values already in its env file.
 *
 * The box keeps received keys per OS user (not per checkout), so every clone
 * and worktree of the project can use them, in a file only that user can read.
 */

/** What `mlj pair` prints and `mlj grant` reads. Nothing in it is secret. */
interface PairingCode {
  relay: string;
  /** Relay mailbox id: base64url(sha256(readToken)). */
  mailbox: string;
  /** The box's X25519 public key (base64url). */
  publicKey: string;
  machine: string;
  project: string;
  /** Name the file's values are bound to (its header's "name"). */
  name: string;
  /** The env file, relative to the project root, so `mlj grant` opens the same one. */
  file: string;
  /** Fingerprint of the data key the box's env file uses, so both sides agree on the file version. */
  keyId: string;
  expiresAt: string;
}

/** A pairing this machine started, waiting for `mlj grant`. */
interface Pending extends PairingCode {
  /** Only this machine knows it, so only it can collect the grant. */
  readToken: string;
  /** X25519 private key (JWK "d"). */
  privateKey: string;
}

/** Everything this machine keeps, by "project/name". */
interface MachineState {
  keys: Record<string, { keyId: string; key: string }>;
  pending: Record<string, Pending>;
}

const STATE_FILE = join(process.env.MILJO_HOME || join(process.env.XDG_DATA_HOME || join(homedir(), ".local", "share"), "miljo"), "machine.json");
const CODE_PREFIX = "mlj1_";

const loadState = (): MachineState => (existsSync(STATE_FILE) ? JSON.parse(readFileSync(STATE_FILE, "utf8")) : { keys: {}, pending: {} });

function saveState(state: MachineState) {
  mkdirSync(dirname(STATE_FILE), { recursive: true, mode: 0o700 });
  writeFileSync(STATE_FILE, `${JSON.stringify(state, null, 2)}\n`, { mode: 0o600 });
}

const fileId = (ctx: Context) => `${ctx.project}/${ctx.name}`;
const expired = (code: PairingCode) => !(Date.parse(code.expiresAt) > Date.now());

/** Box: the data key with fingerprint `keyId` that this machine was given for the file earlier, if any. */
export function storedKey(ctx: Context, keyId: string): Buffer | undefined {
  const stored = loadState().keys[fileId(ctx)];
  return stored?.keyId === keyId ? Buffer.from(stored.key, "base64") : undefined;
}

/** Box: the data key this machine was given for the file, stored earlier or arriving now for a pairing it started. */
export async function pairedKey(ctx: Context, file: EnvFile): Promise<Buffer | undefined> {
  const stored = storedKey(ctx, file.meta!.keyId);
  if (stored) return stored;
  const p = loadState().pending[fileId(ctx)];
  if (!p || p.keyId !== file.meta!.keyId || expired(p)) return undefined;
  try {
    const key = await collectGrant(ctx, file, p);
    if (key) process.stderr.write(`${display(ctx.file)}: this machine is now paired for it\n`);
    return key;
  } catch (err) {
    warn((err as Error).message);
    return undefined;
  }
}

/** Box, after the KMS refused: show the `mlj grant` command (reusing a pairing that's still waiting) and, in a terminal, wait for it. */
export async function pairThisMachine(ctx: Context, file: EnvFile, relay: string, cause: MiljoError): Promise<Buffer> {
  const waiting = loadState().pending[fileId(ctx)];
  const p = waiting && waiting.keyId === file.meta!.keyId && !expired(waiting) ? waiting : startPairing(ctx, file.meta!.keyId, relay);
  process.stderr.write(`${style("33", "miljo:")} this machine can't decrypt ${display(ctx.file)} yet\n  ${dim(cause.message.split("\n")[0]!)}\n`);
  printGrantInstructions(p);
  if (!isatty(0) || !isatty(2)) {
    throw new MiljoError(`waiting for access to ${display(ctx.file)}`, "run the `mlj grant` command above on a machine with access, then run this again");
  }
  const key = await waitForGrant(ctx, file, p);
  process.stderr.write(`${style("32", "✔")} paired: this machine can now decrypt ${display(ctx.file)}\n`);
  return key;
}

/** Box: a new pairing for the env file, replacing any earlier one. */
export function startPairing(ctx: Context, keyId: string, relay: string, machine = hostname()): Pending {
  const { privateKey, publicKey } = generateKeyPairSync("x25519");
  const readToken = randomBytes(32).toString("base64url");
  const p: Pending = {
    relay: checkRelay(relay),
    mailbox: createHash("sha256").update(readToken).digest("base64url"),
    publicKey: publicKey.export({ format: "jwk" }).x!,
    machine,
    project: ctx.project,
    name: ctx.name,
    file: pairingPath(ctx),
    keyId,
    expiresAt: new Date(Date.now() + 10 * 60_000).toISOString(),
    readToken,
    privateKey: privateKey.export({ format: "jwk" }).d!,
  };
  const state = loadState();
  state.pending[fileId(ctx)] = p;
  saveState(state);
  return p;
}

export function pairingCode({ readToken, privateKey, ...code }: Pending): string {
  return CODE_PREFIX + Buffer.from(JSON.stringify(code)).toString("base64url");
}

/** Tell the user how to grant this machine access (on stderr, so a command's stdout stays clean). */
export function printGrantInstructions(p: Pending): void {
  const minutes = Math.max(1, Math.round((Date.parse(p.expiresAt) - Date.now()) / 60_000));
  process.stderr.write(
    `\nTo give "${p.machine}" access to ${p.file}, run this on a machine that can decrypt it,\n` +
      `in a checkout of ${p.project} ${dim(`(valid for ${minutes} more minute${minutes === 1 ? "" : "s"})`)}:\n\n` +
      `  mlj grant ${pairingCode(p)}\n\n`,
  );
}

/** Box: poll the relay until the grant arrives or the pairing expires. */
export async function waitForGrant(ctx: Context, file: EnvFile, p: Pending): Promise<Buffer> {
  process.stderr.write(dim("waiting for it… (Ctrl+C is fine: running mlj here again picks it up later)\n"));
  while (!expired(p)) {
    const key = await collectGrant(ctx, file, p);
    if (key) return key;
    await new Promise((r) => setTimeout(r, 2000));
  }
  throw new MiljoError("the pairing code expired before it was granted", "run the command again for a new code");
}

/** Box: collect a grant if one has arrived, check it against the env file and store it. Undefined while the mailbox is empty. */
async function collectGrant(ctx: Context, file: EnvFile, p: Pending): Promise<Buffer | undefined> {
  const res = await relayFetch(`${p.relay}/v1/m/${p.mailbox}`, { headers: { authorization: `Bearer ${p.readToken}` } });
  if (res.status === 204 || res.status === 404) return undefined;
  if (!res.ok) throw new MiljoError(`relay ${new URL(p.relay).host}: ${res.status} ${(await res.text()).slice(0, 200)}`);
  // The mailbox is read-once, so whatever happens next this pairing is used up.
  const state = loadState();
  delete state.pending[fileId(ctx)];
  saveState(state);

  let key: Buffer;
  try {
    const { e, c } = (await res.json()) as { e: string; c: string };
    const privateKey = createPrivateKey({ key: { kty: "OKP", crv: "X25519", d: p.privateKey, x: p.publicKey }, format: "jwk" });
    key = open(grantKey(privateKey, e, e, p), Buffer.from(c, "base64"), grantAad(p));
    // AES-GCM authenticates: only the real data key opens a value of the file.
    const [name, value] = [...file.vars()].find(([, v]) => isEncrypted(v) && v.split(":")[1] === p.keyId)!;
    decryptValue(ctx, key, name, value);
  } catch {
    throw new MiljoError(`the received key isn't the data key of ${display(ctx.file)}, so it was ignored`, "run `mlj pair` again");
  }
  state.keys[fileId(ctx)] = { keyId: p.keyId, key: key.toString("base64") };
  saveState(state);
  return key;
}

/** Laptop: what the user pasted into `mlj grant`. */
export function decodeCode(text: string): PairingCode {
  const bad = new MiljoError("that isn't a valid pairing code", "copy the whole mlj1_… code that `mlj pair` printed");
  if (!text.startsWith(CODE_PREFIX)) throw bad;
  let code: PairingCode;
  try {
    code = JSON.parse(Buffer.from(text.slice(CODE_PREFIX.length), "base64url").toString());
  } catch {
    throw bad;
  }
  const fields = ["relay", "mailbox", "publicKey", "machine", "project", "name", "file", "keyId", "expiresAt"] as const;
  if (fields.some((f) => typeof code?.[f] !== "string") || !/^[\w-]{43}$/.test(code.mailbox) || !/^[\w-]{43}$/.test(code.publicKey)) throw bad;
  // `mlj grant` opens this path: a relative path of plain file name characters, never outside the project.
  if (!/^[\w.-]+(\/[\w.-]+)*$/.test(code.file) || code.file.split("/").includes("..")) throw bad;
  // Shown in a prompt: letters, digits, dots and dashes only, so a code can't spoof prompt text.
  return { ...code, relay: checkRelay(code.relay), machine: code.machine.replace(/[^\w.-]/g, "-").slice(0, 40) };
}

/** Laptop: seal the data key to the box and drop it in its mailbox. */
export async function sendGrant(code: PairingCode, dataKey: Buffer): Promise<void> {
  if (expired(code)) throw new MiljoError("this pairing code has expired", `run \`mlj pair\` on ${code.machine} again`);
  const ephemeral = generateKeyPairSync("x25519");
  const e = ephemeral.publicKey.export({ format: "jwk" }).x!;
  const body = JSON.stringify({ e, c: seal(grantKey(ephemeral.privateKey, code.publicKey, e, code), dataKey, grantAad(code)).toString("base64") });
  const res = await relayFetch(`${code.relay}/v1/m/${code.mailbox}`, { method: "PUT", body, headers: { "content-type": "application/json" } });
  if (res.status === 409) throw new MiljoError("this pairing code was already used", "run `mlj pair` on the other machine again for a new one");
  if (!res.ok) throw new MiljoError(`relay ${new URL(code.relay).host} refused the grant: ${res.status} ${(await res.text()).slice(0, 200)}`);
}

/** Box: forget the file's key and any pairing in progress. Returns whether there was a key. */
export function forgetPairing(ctx: Context): boolean {
  const state = loadState();
  const had = fileId(ctx) in state.keys;
  delete state.keys[fileId(ctx)];
  delete state.pending[fileId(ctx)];
  saveState(state);
  return had;
}

/** X25519 between one side's private key and the other's public key, salted with both public keys of the exchange. */
function grantKey(privateKey: KeyObject, peerPublic: string, ephemeralPublic: string, code: PairingCode): Buffer {
  const shared = diffieHellman({ privateKey, publicKey: createPublicKey({ key: { kty: "OKP", crv: "X25519", x: peerPublic }, format: "jwk" }) });
  return Buffer.from(hkdfSync("sha256", shared, `${ephemeralPublic}.${code.publicKey}`, "miljo/v1/grant-key", 32));
}

const grantAad = (c: PairingCode) => JSON.stringify(["miljo/v1/grant", c.project, c.name, c.keyId, c.mailbox]);

/** The file's path relative to the project root, so `mlj grant` on another machine finds the same file. */
function pairingPath(ctx: Context): string {
  const rel = relative(ctx.root, ctx.file);
  return (rel.startsWith("..") || isAbsolute(rel) ? basename(ctx.file) : rel).replace(/\\/g, "/");
}

/** Relay base URL: https, or http on localhost for tests and local relays. */
function checkRelay(url: string): string {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new MiljoError(`invalid relay URL "${url}"`);
  }
  if (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(parsed.hostname))) {
    throw new MiljoError(`relay ${parsed.origin} must use https`);
  }
  return parsed.href.replace(/\/+$/, "");
}

async function relayFetch(url: string, init: RequestInit): Promise<Response> {
  try {
    return await fetch(url, { ...init, signal: AbortSignal.timeout(15_000) });
  } catch (err) {
    throw new MiljoError(`could not reach the relay at ${new URL(url).host}: ${(err as Error).message}`);
  }
}
