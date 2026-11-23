import { existsSync, readFileSync } from "node:fs";
import { NAME_RE } from "./names";
import { formatValue, parseEntries, type Entry } from "./dotenv";
import { MiljoError } from "./errors";
import { parseIdentity, type KmsIdentity } from "./providers";

/**
 * An environment file is an ordinary .env file:
 *
 *   #miljo encrypted env · names are readable, values need KMS access · edit with `mlj set`
 *   #miljo {"v":1,"project":"acme-web","environment":"staging","kms":{…},"wrappedKey":"…"}
 *   # Database
 *   DATABASE_URL=encrypted:5HKVBNnqzoRNL2TmMdhVc…
 *   PORT=3000
 *
 * Values prefixed with `encrypted:` are AES-256-GCM ciphertext under the
 * file's data key; the `#miljo {…}` header holds that data key wrapped by
 * the KMS. Anything else is a plaintext value and is injected as-is.
 */
export interface Meta {
  v: 1;
  project: string;
  environment: string;
  kms: KmsIdentity;
  wrappedKey: string;
  keyVersion?: string;
  /** Fingerprint of the data key. Every value records it too, so values sealed under another data key are spotted by name. */
  keyId?: string;
}

export const KEY_ID_RE = /^[0-9a-f]{8}$/;

const HEADER = "#miljo";
const BANNER = "#miljo encrypted env · names are readable, values need KMS access · edit with `mlj set` or `mlj encrypt`";
export const ENCRYPTED = "encrypted:";

export const isEncrypted = (value: string) => value.startsWith(ENCRYPTED);

export class EnvFile {
  constructor(
    public entries: Entry[] = [],
    public meta?: Meta,
  ) {}

  static parse(text: string, where: string): EnvFile {
    const entries = parseEntries(text);
    let meta: Meta | undefined;
    const body: Entry[] = [];
    for (const entry of entries) {
      if (entry.kind === "text" && entry.raw.startsWith(HEADER)) {
        const json = entry.raw.slice(HEADER.length).trim();
        if (json.startsWith("{")) meta = parseMeta(json, where);
        continue; // header lines are regenerated on write
      }
      if (entry.kind === "var" && !NAME_RE.test(entry.name)) throw new MiljoError(`${where}: invalid variable name "${entry.name}"`);
      body.push(entry);
    }
    return new EnvFile(body, meta);
  }

  static read(path: string, where: string): EnvFile | undefined {
    return existsSync(path) ? EnvFile.parse(readFileSync(path, "utf8"), where) : undefined;
  }

  /** Variables in file order; for duplicates the last one wins, like dotenv. */
  vars(): Map<string, string> {
    const out = new Map<string, string>();
    for (const e of this.entries) if (e.kind === "var") out.set(e.name, e.value);
    return out;
  }

  /** Replace the variable in place (keeping its position), or append it. */
  set(name: string, value: string): void {
    const raw = `${name}=${formatValue(value)}`;
    const last = this.entries.findLastIndex((e) => e.kind === "var" && e.name === name);
    if (last < 0) {
      this.entries.push({ kind: "var", name, value, raw });
      return;
    }
    this.entries[last] = { kind: "var", name, value, raw };
    this.entries = this.entries.filter((e, i) => i >= last || e.kind !== "var" || e.name !== name);
  }

  remove(name: string): boolean {
    const before = this.entries.length;
    this.entries = this.entries.filter((e) => e.kind !== "var" || e.name !== name);
    return this.entries.length !== before;
  }

  serialize(): string {
    const header = this.meta ? [BANNER, `${HEADER} ${JSON.stringify(this.meta)}`] : [];
    return `${[...header, ...this.entries.map((e) => e.raw)].join("\n")}\n`;
  }
}

function parseMeta(json: string, where: string): Meta {
  let meta: any;
  try {
    meta = JSON.parse(json);
  } catch (err) {
    throw new MiljoError(`${where}: unreadable #miljo header: ${(err as Error).message}`);
  }
  if (
    meta?.v !== 1 ||
    typeof meta.project !== "string" ||
    typeof meta.environment !== "string" ||
    typeof meta.wrappedKey !== "string" ||
    (meta.keyVersion !== undefined && typeof meta.keyVersion !== "string") ||
    (meta.keyId !== undefined && (typeof meta.keyId !== "string" || !KEY_ID_RE.test(meta.keyId)))
  ) {
    throw new MiljoError(`${where}: malformed #miljo header`);
  }
  // The header is untrusted input: keep only a validated key identity, never commands or endpoints.
  const kms = parseIdentity(meta.kms);
  if ("problem" in kms) throw new MiljoError(`${where}: malformed #miljo header: ${kms.problem}`, "restore the header line from git history");
  return {
    v: 1,
    project: meta.project,
    environment: meta.environment,
    kms: kms.identity,
    wrappedKey: meta.wrappedKey,
    ...(meta.keyVersion !== undefined ? { keyVersion: meta.keyVersion } : {}),
    ...(meta.keyId !== undefined ? { keyId: meta.keyId } : {}),
  };
}

/** Values look like `encrypted:<keyId>:<base64>`; files from before key ids have `encrypted:<base64>`. */
export function splitEncrypted(value: string): { keyId?: string; blob: string } {
  const rest = value.slice(ENCRYPTED.length);
  const colon = rest.indexOf(":"); // base64 never contains ":"
  return colon < 0 ? { blob: rest } : { keyId: rest.slice(0, colon), blob: rest.slice(colon + 1) };
}
