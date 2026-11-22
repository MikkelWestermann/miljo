#!/usr/bin/env node
import { undoBunEnvAutoload } from "./bunenv";
import { main } from "./cli";
import { MiljoError } from "./errors";
import { dim, style } from "./ui";

undoBunEnvAutoload();

main(process.argv.slice(2)).catch((err) => {
  if (err instanceof MiljoError) {
    process.stderr.write(`${style("31", "miljo:")} ${err.message}\n`);
    if (err.hint) process.stderr.write(`  ${dim(`hint: ${err.hint}`)}\n`);
  } else {
    process.stderr.write(`${style("31", "miljo: unexpected error:")} ${err?.stack ?? err}\n`);
  }
  process.exit(1);
});
