import { createHash, createPrivateKey, createPublicKey, diffieHellman, generateKeyPairSync, hkdfSync, randomBytes } from "node:crypto";
import { hostname } from "node:os";
import { PROJECT_RE } from "./config";
import { open, seal } from "./crypto";
import { MiljoError } from "./errors";
import { dropPending, savePending, storeKey, type Pending } from "./machine";
import { dim } from "./ui";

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
 */

export const PAIRING_TTL_MS = 10 * 60_000;
/** Public relay used when neither --relay, $MILJO_RELAY nor "relay" in miljo.json is set. Unset until one is deployed. */
export const DEFAULT_RELAY: string | undefined = undefined;
const CODE_PREFIX = "mlj1_";

/** What `mlj pair` prints and `mlj grant` reads. Nothing in it is secret. */
export interface PairingCode {
  relay: string;
  mailbox: string;
  /** Box's X25519 public key (base64url). */
  publicKey: string;
  machine: string;
  project: string;
  /** Name the file's values are bound to (its header's "name"). */
  name: string;
  /** The env file, relative to the project root. */
  file: string;
  /** Fingerprint of the data key the box's env file uses, so both sides agree on the file version. */
  keyId: string;
  expiresAt: string;
}

const b64url = (buf: Buffer) => buf.toString("base64url");

export function encodeCode(code: PairingCode): string {
  const short = { r: code.relay, m: code.mailbox, k: code.publicKey, n: code.machine, p: code.project, e: code.name, f: code.file, i: code.keyId, x: code.expiresAt };
  return CODE_PREFIX + b64url(Buffer.from(JSON.stringify(short)));
}

export function decodeCode(text: string): PairingCode {
  const bad = () => new MiljoError("that isn't a valid pairing code", "copy the whole mlj1_… code that `mlj pair` printed");
  const trimmed = text.trim();
  if (!trimmed.startsWith(CODE_PREFIX)) throw bad();
  let s: Record<string, unknown>;
  try {
    s = JSON.parse(Buffer.from(trimmed.slice(CODE_PREFIX.length), "base64url").toString("utf8"));
  } catch {
    throw bad();
  }
  const fields = ["r", "m", "k", "n", "p", "e", "f", "i", "x"] as const;
  if (!s || fields.some((f) => typeof s[f] !== "string")) throw bad();
  const code: PairingCode = {
    relay: s.r as string,
    mailbox: s.m as string,
    publicKey: s.k as string,
    machine: machineName(s.n as string),
    project: s.p as string,
    name: s.e as string,
    file: s.f as string,
    keyId: s.i as string,
    expiresAt: s.x as string,
  };
  if (
    !/^[\w-]{43}$/.test(code.mailbox) ||
    !/^[\w-]{43}$/.test(code.publicKey) ||
    !/^[0-9a-f]{8}$/.test(code.keyId) ||
    !PROJECT_RE.test(code.project) ||
    !/^[\w.-]+$/.test(code.name) ||
    !SAFE_PATH.test(code.file) ||
    code.file.split("/").includes("..") ||
    Number.isNaN(Date.parse(code.expiresAt))
  ) {
    throw bad();
  }
  relayBase(code.relay);
  return code;
}

/** Validated relay base URL (https, or http on localhost for tests and local relays). */
export function relayBase(url: string): string {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new MiljoError(`invalid relay URL "${url}"`);
  }
  const local = ["localhost", "127.0.0.1", "[::1]"].includes(parsed.hostname);
  if (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && local)) {
    throw new MiljoError(`relay ${parsed.origin} must use https`);
  }
  return parsed.href.replace(/\/+$/, "");
}

/** A machine name for prompts: letters, digits, dots and dashes only, so a code can't spoof prompt text. */
export function machineName(name?: string): string {
  const clean = (name || hostname() || "machine").replace(/[^\w.-]/g, "-").slice(0, 40);
  return clean || "machine";
}

const grantAad = (c: { project: string; name: string; keyId: string; mailbox: string }) =>
  JSON.stringify(["miljo/v1/grant", c.project, c.name, c.keyId, c.mailbox]);

/** A relative path of ordinary file name characters (no leading slash). */
const SAFE_PATH = /^[\w.-]+(\/[\w.-]+)*$/;

function grantKey(privateKey: Parameters<typeof createPrivateKey>[0], peerPublic: string, ephemeralPublic: string, boxPublic: string): Buffer {
  const shared = diffieHellman({
    privateKey: createPrivateKey(privateKey),
    publicKey: createPublicKey({ key: { kty: "OKP", crv: "X25519", x: peerPublic }, format: "jwk" }),
  });
  return Buffer.from(hkdfSync("sha256", shared, Buffer.from(`${ephemeralPublic}.${boxPublic}`), "miljo/v1/grant-key", 32));
}

/** Box side: a new pairing for this env file. Saves the private half locally. */
export function startPairing(opts: { project: string; name: string; file: string; keyId: string; relay: string; machine?: string }): { code: string; pending: Pending } {
  const { privateKey } = generateKeyPairSync("x25519");
  const jwk = privateKey.export({ format: "jwk" }) as { d: string; x: string };
  const readToken = b64url(randomBytes(32));
  const pending: Pending = {
    project: opts.project,
    name: opts.name,
    file: opts.file,
    keyId: opts.keyId,
    machine: machineName(opts.machine),
    relay: relayBase(opts.relay),
    mailbox: b64url(createHash("sha256").update(readToken).digest()),
    readToken,
    privateKey: { d: jwk.d, x: jwk.x },
    expiresAt: new Date(Date.now() + PAIRING_TTL_MS).toISOString(),
  };
  savePending(pending);
  return { code: pairingCode(pending), pending };
}

/** The code for a pairing this machine started (the public key is the private key's "x"). */
export function pairingCode(p: Pending): string {
  return encodeCode({
    relay: p.relay,
    mailbox: p.mailbox,
    publicKey: p.privateKey.x,
    machine: p.machine,
    project: p.project,
    name: p.name,
    file: p.file,
    keyId: p.keyId,
    expiresAt: p.expiresAt,
  });
}

/** Tell the user how to grant this machine access (on stderr, so a command's stdout stays clean). */
export function printGrantInstructions(p: Pending, out: (text: string) => void = (t) => process.stderr.write(t)): void {
  const minutes = Math.max(1, Math.round((Date.parse(p.expiresAt) - Date.now()) / 60_000));
  out(`\nTo give "${p.machine}" access to ${p.file}, run this on a machine that can decrypt it,\n`);
  out(`in a checkout of ${p.project} ${dim(`(valid for ${minutes} more minute${minutes === 1 ? "" : "s"})`)}:\n\n`);
  out(`  mlj grant ${pairingCode(p)}\n\n`);
}

/** Poll the relay until the grant arrives (returns the stored key) or the pairing expires. */
export async function waitForGrant(p: Pending, verify: (key: Buffer) => void): Promise<Buffer> {
  process.stderr.write(dim("waiting for it… (Ctrl+C is fine: running mlj here again picks it up later)\n"));
  const interval = Number(process.env.MILJO_PAIR_POLL_MS) || 2000;
  while (Date.parse(p.expiresAt) > Date.now()) {
    const key = await collectGrant(p, verify);
    if (key) return key;
    await new Promise((r) => setTimeout(r, interval));
  }
  dropPending(p);
  throw new MiljoError("the pairing code expired before it was granted", "run the command again for a new code");
}

/** Laptop side: seal the data key to the box and drop it in its mailbox. */
export async function sendGrant(code: PairingCode, dataKey: Buffer): Promise<void> {
  const eph = generateKeyPairSync("x25519");
  const ephPublic = eph.publicKey.export({ format: "jwk" }).x!;
  const kek = grantKey({ key: eph.privateKey.export({ format: "jwk" }), format: "jwk" }, code.publicKey, ephPublic, code.publicKey);
  const body = JSON.stringify({ v: 1, e: ephPublic, c: seal(kek, dataKey, grantAad(code)).toString("base64") });
  const res = await relayFetch(`${code.relay}/v1/m/${code.mailbox}`, { method: "PUT", body, headers: { "content-type": "application/json" } });
  if (res.status === 409) throw new MiljoError("this pairing code was already used", "run `mlj pair` on the other machine again for a new one");
  if (!res.ok) throw new MiljoError(`relay ${new URL(code.relay).host} refused the grant: ${res.status} ${(await res.text()).slice(0, 200)}`);
}

/**
 * Box side: collect a grant if one has arrived. Returns the data key once it
 * has passed `verify` and been stored; undefined while the mailbox is empty.
 */
export async function collectGrant(p: Pending, verify: (key: Buffer) => void): Promise<Buffer | undefined> {
  const res = await relayFetch(`${p.relay}/v1/m/${p.mailbox}`, { method: "GET", headers: { authorization: `Bearer ${p.readToken}` } });
  if (res.status === 204 || res.status === 404) return undefined;
  if (!res.ok) throw new MiljoError(`relay ${new URL(p.relay).host}: ${res.status} ${(await res.text()).slice(0, 200)}`);
  // The mailbox is read-once, so whatever happens next this pairing is used up.
  dropPending(p);
  let key: Buffer;
  try {
    const body = (await res.json()) as { e: string; c: string };
    const kek = grantKey({ key: { kty: "OKP", crv: "X25519", ...p.privateKey }, format: "jwk" }, body.e, body.e, p.privateKey.x);
    key = open(kek, Buffer.from(body.c, "base64"), grantAad(p));
    verify(key);
  } catch (err) {
    if (err instanceof MiljoError) throw err;
    throw new MiljoError("received a pairing grant that doesn't open the env file, so it was ignored", "run `mlj pair` again");
  }
  storeKey({ project: p.project, name: p.name, keyId: p.keyId, key: key.toString("base64"), machine: p.machine, pairedAt: new Date().toISOString() });
  return key;
}

async function relayFetch(url: string, init: RequestInit): Promise<Response> {
  try {
    return await fetch(url, { ...init, signal: AbortSignal.timeout(15_000) });
  } catch (err) {
    throw new MiljoError(`could not reach the relay at ${new URL(url).host}: ${(err as Error).message}`);
  }
}
