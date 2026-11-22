/**
 * Minimal dotenv parser/serializer that keeps the original lines, so miljo can
 * edit a .env file in place without losing comments, grouping or order.
 * Supports `export` prefixes, comments, single/double/backtick quotes,
 * multi-line quoted values and escapes inside double quotes. No expansion.
 */

export type Entry =
  | { kind: "var"; name: string; value: string; raw: string }
  | { kind: "text"; raw: string };

const ASSIGN = /^\s*(?:export\s+)?([\w.-]+)\s*=\s*(.*)$/;
const ESCAPES: Record<string, string> = { n: "\n", r: "\r", t: "\t" };

function closingQuote(s: string, quote: string): number {
  for (let i = 0; i < s.length; i++) {
    if (quote === '"' && s[i] === "\\") i++;
    else if (s[i] === quote) return i;
  }
  return -1;
}

/** Unquoted values end at a `#` that starts the value or follows whitespace. */
const unquoted = (rest: string) => rest.replace(/(^|\s)#.*$/, "").trim();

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
    const name = m[1]!;
    const rest = m[2]!;
    const quote = rest[0];
    if (quote !== '"' && quote !== "'" && quote !== "`") {
      entries.push({ kind: "var", name, value: unquoted(rest), raw: line });
      continue;
    }
    let body = rest.slice(1);
    let raw = line;
    let end = i;
    let close = closingQuote(body, quote);
    while (close < 0 && end + 1 < lines.length) {
      end++;
      body += `\n${lines[end]}`;
      raw += `\n${lines[end]}`;
      close = closingQuote(body, quote);
    }
    if (close < 0) {
      // Unterminated quote: treat the line as a plain value rather than swallowing the file.
      entries.push({ kind: "var", name, value: unquoted(rest), raw: line });
      continue;
    }
    i = end;
    let value = body.slice(0, close);
    if (quote === '"') value = value.replace(/\\([nrt"\\])/g, (_, c: string) => ESCAPES[c] ?? c);
    entries.push({ kind: "var", name, value, raw });
  }
  return entries;
}

export function parseDotenv(source: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const entry of parseEntries(source)) if (entry.kind === "var") out[entry.name] = entry.value;
  return out;
}

/** Quote a value only when it needs it. */
export function formatValue(value: string): string {
  if (/^[\w./:@+,=%-]*$/.test(value)) return value;
  return `"${value.replace(/\\/g, "\\\\").replace(/"/g, '\\"').replace(/\n/g, "\\n").replace(/\r/g, "\\r")}"`;
}

export function serializeDotenv(values: Record<string, string>): string {
  return Object.entries(values)
    .map(([name, value]) => `${name}=${formatValue(value)}\n`)
    .join("");
}

export function serializeShell(values: Record<string, string>): string {
  return Object.entries(values)
    .map(([name, value]) => `export ${name}='${value.replace(/'/g, `'\\''`)}'\n`)
    .join("");
}
