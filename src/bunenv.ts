import { existsSync, readFileSync } from "node:fs";
import { basename, join } from "node:path";
import { parseDotenv } from "./dotenv";

/** Files the Bun runtime loads into process.env on its own when started as `bun`. */
const BUN_AUTOLOADED = [".env", ".env.local", ".env.development", ".env.production", ".env.test"];

/**
 * Under the Bun runtime (`bun mlj.js`, `bunx --bun mlj`, `bun --bun run dev`),
 * Bun has already loaded .env, .env.local, ... into process.env before miljo
 * runs. miljo would then treat those values like shell exports: they'd beat the
 * shared env, and an encrypted .env.development would even inject ciphertext.
 * Remove exactly what Bun loaded (same name and value), so only explicit
 * `localOverrides` apply. Node, and Bun invoked as `node`, don't do this.
 */
export function undoBunEnvAutoload(cwd = process.cwd()): void {
  const main = (globalThis as { Bun?: { main: string } }).Bun?.main;
  if (!main || basename(process.argv0).replace(/\.exe$/, "") === "node") return;
  // Compiled binaries are built with --no-compile-autoload-dotenv.
  if (main.startsWith("/$bunfs/") || main.includes("~BUN")) return;

  for (const file of BUN_AUTOLOADED) {
    const path = join(cwd, file);
    if (!existsSync(path)) continue;
    for (const [name, value] of Object.entries(parseDotenv(readFileSync(path, "utf8")))) {
      if (process.env[name] === value) delete process.env[name];
    }
  }
}
