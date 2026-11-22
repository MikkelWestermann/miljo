// Standalone executables (no Node/Bun needed) for GitHub releases / curl installs.
// Usage: bun run compile            -> all targets
//        bun run compile linux-x64  -> one target
import { $ } from "bun";

const all = ["linux-x64", "linux-arm64", "darwin-x64", "darwin-arm64", "windows-x64"];
const targets = process.argv.slice(2).length ? process.argv.slice(2) : all;

for (const target of targets) {
  const outfile = `dist/bin/mlj-${target}${target.startsWith("windows") ? ".exe" : ""}`;
  // Never let the binary auto-load .env / bunfig.toml: miljo decides what goes into the child env.
  await $`bun build src/bin.ts --compile --minify --target=bun-${target} --no-compile-autoload-dotenv --no-compile-autoload-bunfig --outfile ${outfile}`.quiet();
  console.log(outfile);
}
