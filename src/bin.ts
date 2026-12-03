#!/usr/bin/env node
import { existsSync, readFileSync } from "node:fs";
import { basename } from "node:path";
import { main } from "./cli";
import { parseDotenv } from "./envfile";
import { MiljoError } from "./errors";
import { dim, style } from "./ui";

// Started as `bun` (`bunx --bun mlj`, `bun --bun run dev`), Bun has already loaded .env, .env.local, ...
// into process.env. miljo would treat those like shell exports: they'd beat the shared env, and an
// encrypted .env.development would even inject ciphertext. So remove exactly what Bun loaded.
// Node doesn't do this, and compiled binaries are built with --no-compile-autoload-dotenv.
const bunMain = (globalThis as { Bun?: { main: string } }).Bun?.main;
const bunAutoloaded = bunMain && basename(process.argv0, ".exe") !== "node" && !bunMain.startsWith("/$bunfs/") && !bunMain.includes("~BUN");
if (bunAutoloaded) {
  for (const file of [".env", ".env.local", ".env.development", ".env.production", ".env.test"]) {
    if (!existsSync(file)) continue;
    for (const [name, value] of Object.entries(parseDotenv(readFileSync(file, "utf8")))) {
      if (process.env[name] === value) delete process.env[name];
    }
  }
}

main(process.argv.slice(2)).catch((err) => {
  if (err instanceof MiljoError) {
    process.stderr.write(`${style("31", "miljo:")} ${err.message}\n`);
    if (err.hint) process.stderr.write(`  ${dim(`hint: ${err.hint}`)}\n`);
  } else {
    process.stderr.write(`${style("31", "miljo: unexpected error:")} ${err?.stack ?? err}\n`);
  }
  process.exit(1);
});
