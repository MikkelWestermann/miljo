import { formatValue, parseEntries, type Entry } from "./dotenv";
import { MiljoError } from "./errors";
import type { KmsIdentity } from "./providers";

/**
 * An env file is an ordinary .env file:
 *
 *   #miljo encrypted env · names are readable, values need KMS access · edit with `mlj set`
 *   #miljo {"v":1,"project":"acme-web","name":"staging","kms":{…},"wrappedKey":"…","keyId":"3f9a07c2"}
 *   # Database
 *   DATABASE_URL=encrypted:3f9a07c2:5HKVBNnqzoRNL2TmMdhVc…
 *   PORT=3000
 *
 * Values like `encrypted:<keyId>:<base64>` are AES-256-GCM ciphertext under
 * the file's data key; the `#miljo {…}` header holds that data key wrapped by
 * the KMS. Anything else is a plaintext value and is injected as-is.
 */
export interface Meta {
  v: 1;
  project: string;
  /** Label the values are bound to (from the file name when it was created), so ciphertext can't move between files. */
  name: string;
  kms: KmsIdentity;
  wrappedKey: string;
  /** Exact key version used to wrap, when the provider needs it to unwrap (Azure). */
  keyVersion?: string;
  /** Fingerprint of the data key. Every value records it too, so values sealed under another data key are spotted by name. */
  keyId: string;
}

/** Valid variable names. */
export const NAME_RE = /^[A-Za-z_][\w.-]*$/;

export const isEncrypted = (value: string) => value.startsWith("encrypted:");

const BANNER = "#miljo encrypted env · names are readable, values need KMS access · edit with `mlj set` or `mlj encrypt`";

/** Fields a header may name per provider. Commands, profiles and endpoints never come from an env file. */
const IDENTITY_FIELDS: Record<KmsIdentity["provider"], string[]> = {
  aws: ["provider", "key", "region"],
  gcp: ["provider", "key"],
  azure: ["provider", "key"],
  "1password": ["provider", "key"],
  command: ["provider"],
};

export class EnvFile {
  constructor(
    public entries: Entry[] = [],
    public meta?: Meta,
  ) {}

  static parse(text: string, where: string): EnvFile {
    const file = new EnvFile();
    for (const entry of parseEntries(text)) {
      if (entry.kind === "text" && entry.raw.startsWith("#miljo")) {
        // Header lines are regenerated on write.
        if (entry.raw.startsWith("#miljo {")) file.meta = parseMeta(entry.raw.slice("#miljo ".length), where);
        continue;
      }
      if (entry.kind === "var" && !NAME_RE.test(entry.name)) throw new MiljoError(`${where}: invalid variable name "${entry.name}"`);
      file.entries.push(entry);
    }
    // Encrypted values can't be read without the header, and must not end up next to values under a new key.
    if (!file.meta && [...file.vars().values()].some(isEncrypted)) {
      throw new MiljoError(`${where} has encrypted values but no #miljo header`, "restore the header line from git history");
    }
    return file;
  }

  /** Variables in file order; for duplicates the last one wins, like dotenv. */
  vars(): Map<string, string> {
    const out = new Map<string, string>();
    for (const e of this.entries) if (e.kind === "var") out.set(e.name, e.value);
    return out;
  }

  /** Replace the variable in place (keeping its position), or append it. */
  set(name: string, value: string): void {
    const entry: Entry = { kind: "var", name, value, raw: `${name}=${formatValue(value)}` };
    const last = this.entries.findLastIndex((e) => e.kind === "var" && e.name === name);
    if (last < 0) return void this.entries.push(entry);
    this.entries[last] = entry;
    this.entries = this.entries.filter((e, i) => i >= last || e.kind !== "var" || e.name !== name);
  }

  remove(name: string): void {
    this.entries = this.entries.filter((e) => e.kind !== "var" || e.name !== name);
  }

  serialize(): string {
    const header = this.meta ? [BANNER, `#miljo ${JSON.stringify(this.meta)}`] : [];
    return `${[...header, ...this.entries.map((e) => e.raw)].join("\n")}\n`;
  }
}

/** The header is untrusted input: anything beyond the expected fields is rejected, so a tampered header fails loudly. */
function parseMeta(json: string, where: string): Meta {
  const malformed = (problem: string) =>
    new MiljoError(`${where}: malformed #miljo header: ${problem}`, "restore the header line from git history");
  let meta: any;
  try {
    meta = JSON.parse(json);
  } catch (err) {
    throw malformed((err as Error).message);
  }
  const { v, project, name, kms, wrappedKey, keyVersion, keyId } = meta ?? {};
  if (v !== 1 || [project, name, wrappedKey, keyId].some((s) => typeof s !== "string") || !["string", "undefined"].includes(typeof keyVersion)) {
    throw malformed("expected v, project, name, wrappedKey and keyId");
  }
  const allowed: string[] | undefined = Object.hasOwn(IDENTITY_FIELDS, kms?.provider) ? IDENTITY_FIELDS[kms.provider as KmsIdentity["provider"]] : undefined;
  if (!allowed) throw malformed(`unknown provider ${JSON.stringify(kms?.provider)}`);
  for (const [field, value] of Object.entries(kms)) {
    if (!allowed.includes(field)) throw malformed(`unexpected field "kms.${field}" (commands and endpoints never come from an env file)`);
    if (typeof value !== "string" || !value) throw malformed(`"kms.${field}" must be a non-empty string`);
  }
  if (allowed.includes("key") && !kms.key) throw malformed(`"kms.key" is required for provider "${kms.provider}"`);
  return { v, project, name, kms, wrappedKey, keyVersion, keyId };
}
