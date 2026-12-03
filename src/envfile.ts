import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import type { Context } from "./config";
import { MiljoError } from "./errors";
import type { KmsIdentity } from "./providers";
import { display } from "./ui";

/**
 * An environment file is an ordinary .env file:
 *
 *   #miljo encrypted env · names are readable, values need KMS access · edit with `mlj set`
 *   #miljo {"v":1,"project":"acme-web","environment":"staging","kms":{…},"wrappedKey":"…","keyId":"3f9a07c2"}
 *   # Database
 *   DATABASE_URL=encrypted:3f9a07c2:5HKVBNnqzoRNL2TmMdhVc…
 *   PORT=3000
 *
 * Values like `encrypted:<keyId>:<base64>` are AES-256-GCM ciphertext under
 * the file's data key; the `#miljo {…}` header holds that data key wrapped by
 * the KMS. Anything else is a plaintext value and is injected as-is.
 *
 * The parser keeps the original lines, so miljo can edit a file in place
 * without losing comments, grouping or order. It supports `export` prefixes,
 * comments, single/double/backtick quotes, multi-line quoted values and
 * escapes inside double quotes. No expansion.
 */
export interface Meta {
  v: 1;
  project: string;
  environment: string;
  kms: KmsIdentity;
  wrappedKey: string;
  /** Exact key version used to wrap, when the provider needs it to unwrap (Azure). */
  keyVersion?: string;
  /** Fingerprint of the data key. */
  keyId: string;
}

type Entry = { kind: "var"; name: string; value: string; raw: string } | { kind: "text"; raw: string };

/** Valid variable names. */
export const NAME_RE = /^[A-Za-z_][\w.-]*$/;

export const isEncrypted = (value: string) => value.startsWith("encrypted:");

const BANNER = "#miljo encrypted env · names are readable, values need KMS access · edit with `mlj set` or `mlj encrypt`";

export class EnvFile {
  entries: Entry[] = [];
  meta?: Meta;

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
    return new Map(this.entries.flatMap((e) => (e.kind === "var" ? [[e.name, e.value] as const] : [])));
  }

  /** Replace the variable in place (keeping its position, dropping earlier duplicates), or append it. */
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

export function readEnvFile(ctx: Context): EnvFile | undefined {
  if (!existsSync(ctx.file)) return undefined;
  const file = EnvFile.parse(readFileSync(ctx.file, "utf8"), display(ctx.file));
  // The expected identity comes from miljo.json + the CLI, never from the file itself.
  if (file.meta && (file.meta.project !== ctx.project || file.meta.environment !== ctx.environment)) {
    throw new MiljoError(`${display(ctx.file)} belongs to ${file.meta.project}/${file.meta.environment}, but miljo.json selects ${ctx.project}/${ctx.environment}`);
  }
  return file;
}

export function requireEnvFile(ctx: Context): EnvFile {
  const file = readEnvFile(ctx);
  if (file) return file;
  throw new MiljoError(
    `no env file for "${ctx.environment}" yet (${display(ctx.file)})`,
    `add values with \`mlj set NAME -e ${ctx.environment}\` or \`mlj import .env.local -e ${ctx.environment}\``,
  );
}

export function writeEnvFile(ctx: Context, file: EnvFile): void {
  mkdirSync(dirname(ctx.file), { recursive: true });
  writeFileSync(ctx.file, file.serialize());
}

/** Fields the header may name per provider. Commands, profiles and endpoints only ever come from miljo.json. */
const HEADER_KMS_FIELDS = new Map([
  ["aws", ["provider", "key", "region"]],
  ["gcp", ["provider", "key"]],
  ["azure", ["provider", "key"]],
  ["command", ["provider"]],
]);

/** The header is untrusted input: anything beyond the expected fields is rejected, so a tampered header fails loudly. */
function parseMeta(json: string, where: string): Meta {
  const malformed = (problem: string) => new MiljoError(`${where}: malformed #miljo header: ${problem}`, "restore the header line from git history");
  let meta: any;
  try {
    meta = JSON.parse(json);
  } catch (err) {
    throw malformed((err as Error).message);
  }
  const { v, project, environment, kms, wrappedKey, keyVersion, keyId } = meta ?? {};
  if (v !== 1 || [project, environment, wrappedKey, keyId].some((s) => typeof s !== "string") || !["string", "undefined"].includes(typeof keyVersion)) {
    throw malformed("expected v, project, environment, wrappedKey and keyId");
  }
  const allowed = HEADER_KMS_FIELDS.get(kms?.provider);
  if (!allowed) throw malformed(`unknown provider ${JSON.stringify(kms?.provider)}`);
  for (const [field, value] of Object.entries(kms)) {
    if (!allowed.includes(field)) throw malformed(`unexpected field "kms.${field}" (commands and endpoints only come from miljo.json)`);
    if (typeof value !== "string" || !value) throw malformed(`"kms.${field}" must be a non-empty string`);
  }
  if (allowed.includes("key") && !kms.key) throw malformed(`"kms.key" is required for provider "${kms.provider}"`);
  return { v, project, environment, kms, wrappedKey, keyVersion, keyId };
}

const ASSIGN = /^\s*(?:export\s+)?([\w.-]+)\s*=\s*(.*)$/;
const QUOTED: Record<string, RegExp> = { '"': /^"((?:\\[^]|[^"\\])*)"/, "'": /^'([^']*)'/, "`": /^`([^`]*)`/ };
const ESCAPES: Record<string, string> = { n: "\n", r: "\r", t: "\t" };

export function parseEntries(source: string): Entry[] {
  const lines = source.replace(/\r\n?/g, "\n").split("\n");
  if (lines.at(-1) === "") lines.pop();
  const entries: Entry[] = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    const m = ASSIGN.exec(line);
    if (!m) {
      entries.push({ kind: "text", raw: line });
      continue;
    }
    const [, name, rest] = m as unknown as [string, string, string];
    // A quoted value may run over several lines. Without a closing quote it's read as a plain value.
    const quoted = QUOTED[rest[0] ?? ""]?.exec([rest, ...lines.slice(i + 1)].join("\n"));
    if (!quoted) {
      // Unquoted values end at a `#` that starts the value or follows whitespace.
      entries.push({ kind: "var", name, value: rest.replace(/(^|\s)#.*$/, "").trim(), raw: line });
      continue;
    }
    const lineCount = quoted[0].split("\n").length;
    const value = rest[0] === '"' ? quoted[1]!.replace(/\\([nrt"\\])/g, (_, c: string) => ESCAPES[c] ?? c) : quoted[1]!;
    entries.push({ kind: "var", name, value, raw: lines.slice(i, i + lineCount).join("\n") });
    i += lineCount - 1;
  }
  return entries;
}

export function parseDotenv(source: string): Record<string, string> {
  return Object.fromEntries(parseEntries(source).flatMap((e) => (e.kind === "var" ? [[e.name, e.value]] : [])));
}

/** Quote a value only when it needs it. */
export function formatValue(value: string): string {
  if (/^[\w./:@+,=%-]*$/.test(value)) return value;
  return `"${value.replace(/\\/g, "\\\\").replace(/"/g, '\\"').replace(/\n/g, "\\n").replace(/\r/g, "\\r")}"`;
}
