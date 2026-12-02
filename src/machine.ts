import { createHash } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { keyId } from "./crypto";

/*
 * Data keys this machine received with `mlj pair`, stored per OS user (not per
 * checkout), so every clone and worktree of the project on this machine can
 * use them. Plain files readable only by this user: anything running as this
 * user can read the environments that were paired, which is the point.
 */

export interface StoredKey {
  project: string;
  environment: string;
  keyId: string;
  /** base64 data key */
  key: string;
  /** Machine name the grant was made for. */
  machine: string;
  pairedAt: string;
}

/** A pairing waiting for `mlj grant` on another machine. */
export interface Pending {
  project: string;
  environment: string;
  keyId: string;
  machine: string;
  relay: string;
  /** Relay mailbox id: base64url(sha256(readToken)). */
  mailbox: string;
  /** Only this machine knows it, so only it can collect the grant. */
  readToken: string;
  /** X25519 private key (JWK "d"/"x", base64url). */
  privateKey: { d: string; x: string };
  expiresAt: string;
}

export function machineDir(): string {
  if (process.env.MILJO_HOME) return process.env.MILJO_HOME;
  const data = process.env.XDG_DATA_HOME || join(homedir(), ".local", "share");
  return join(data, "miljo");
}

function dir(sub: "keys" | "pending"): string {
  const path = join(machineDir(), sub);
  mkdirSync(path, { recursive: true, mode: 0o700 });
  return path;
}

function writePrivate(path: string, data: object) {
  writeFileSync(path, `${JSON.stringify(data, null, 2)}\n`, { mode: 0o600 });
  chmodSync(path, 0o600);
}

function readJson<T>(path: string): T | undefined {
  try {
    return JSON.parse(readFileSync(path, "utf8")) as T;
  } catch {
    return undefined;
  }
}

const keyFile = (project: string, environment: string, id: string) =>
  join(dir("keys"), `${createHash("sha256").update(JSON.stringify([project, environment, id])).digest("hex").slice(0, 24)}.json`);

/** The stored data key for this project/environment whose fingerprint is `id`, if this machine was paired for it. */
export function storedKey(project: string, environment: string, id: string): Buffer | undefined {
  const path = keyFile(project, environment, id);
  if (!existsSync(path)) return undefined;
  const stored = readJson<StoredKey>(path);
  if (!stored || stored.project !== project || stored.environment !== environment || stored.keyId !== id) return undefined;
  const key = Buffer.from(stored.key, "base64");
  return key.length === 32 && keyId(key) === id ? key : undefined;
}

export function storeKey(entry: StoredKey): void {
  writePrivate(keyFile(entry.project, entry.environment, entry.keyId), entry);
}

export function storedKeys(): StoredKey[] {
  const path = join(machineDir(), "keys");
  if (!existsSync(path)) return [];
  return readdirSync(path)
    .filter((f) => f.endsWith(".json"))
    .map((f) => readJson<StoredKey>(join(path, f)))
    .filter((k): k is StoredKey => !!k);
}

/** Forget every stored key for this project/environment. Returns how many were removed. */
export function forgetKeys(project: string, environment: string): number {
  let removed = 0;
  for (const k of storedKeys()) {
    if (k.project !== project || k.environment !== environment) continue;
    rmSync(keyFile(k.project, k.environment, k.keyId), { force: true });
    removed++;
  }
  for (const p of pendingPairings(project, environment)) dropPending(p);
  return removed;
}

export function savePending(p: Pending): void {
  writePrivate(join(dir("pending"), `${p.mailbox}.json`), p);
}

export function dropPending(p: Pending): void {
  rmSync(join(machineDir(), "pending", `${p.mailbox}.json`), { force: true });
}

/** Unexpired pairings for this project/environment, newest first. Expired ones are deleted. */
export function pendingPairings(project: string, environment: string): Pending[] {
  const path = join(machineDir(), "pending");
  if (!existsSync(path)) return [];
  const out: Pending[] = [];
  for (const f of readdirSync(path)) {
    const p = readJson<Pending>(join(path, f));
    if (!p) continue;
    if (Date.parse(p.expiresAt) <= Date.now()) {
      dropPending(p);
      continue;
    }
    if (p.project === project && p.environment === environment) out.push(p);
  }
  return out.sort((a, b) => b.expiresAt.localeCompare(a.expiresAt));
}
