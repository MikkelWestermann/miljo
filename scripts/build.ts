// Bundles the CLI into a single dependency-free JS file for npm (runs on Node >= 18 or Bun).
import { chmodSync } from "node:fs";

const result = await Bun.build({
  entrypoints: ["src/bin.ts"],
  outdir: "dist",
  naming: "mlj.js",
  target: "node",
  minify: true,
});
if (!result.success) {
  for (const log of result.logs) console.error(log);
  process.exit(1);
}
chmodSync("dist/mlj.js", 0o755);
console.log(`dist/mlj.js  ${(result.outputs[0]!.size / 1024).toFixed(1)} KB`);
