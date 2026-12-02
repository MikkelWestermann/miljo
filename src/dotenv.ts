/**
 * Minimal dotenv parser that keeps the original lines, so miljo can edit a
 * .env file in place without losing comments, grouping or order. Supports
 * `export` prefixes, comments, single/double/backtick quotes, multi-line
 * quoted values and escapes inside double quotes. No expansion.
 */

export type Entry =
  | { kind: "var"; name: string; value: string; raw: string }
  | { kind: "text"; raw: string };

const ASSIGN = /^\s*(?:export\s+)?([\w.-]+)\s*=\s*(.*)$/;
const QUOTED: Record<string, RegExp> = {
  '"': /^"((?:\\[^]|[^"\\])*)"/,
  "'": /^'([^']*)'/,
  "`": /^`([^`]*)`/,
};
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
  const out: Record<string, string> = {};
  for (const entry of parseEntries(source)) if (entry.kind === "var") out[entry.name] = entry.value;
  return out;
}

/** Quote a value only when it needs it. */
export function formatValue(value: string): string {
  if (/^[\w./:@+,=%-]*$/.test(value)) return value;
  return `"${value.replace(/\\/g, "\\\\").replace(/"/g, '\\"').replace(/\n/g, "\\n").replace(/\r/g, "\\r")}"`;
}
