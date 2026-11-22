import { chmodSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

/**
 * A directory of fake CLIs (aws, gcloud, op, ...). Each logs its argv to
 * `log` and then runs the given sh snippet, which can branch on "$*".
 */
export function fakeClis(scripts: Record<string, string>): { bin: string; log: string; calls: () => string[] } {
  const bin = mkdtempSync(join(tmpdir(), "miljo-fakebin-"));
  const log = join(bin, "calls.log");
  writeFileSync(log, "");
  for (const [name, body] of Object.entries(scripts)) {
    const path = join(bin, name);
    writeFileSync(path, `#!/bin/sh\nprintf '%s\\n' "${name} $*" >> '${log}'\n${body}\n`);
    chmodSync(path, 0o755);
  }
  return { bin, log, calls: () => readFileSync(log, "utf8").split("\n").filter(Boolean) };
}
