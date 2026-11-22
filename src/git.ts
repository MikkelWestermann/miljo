import { spawnSync } from "node:child_process";
import { dirname } from "node:path";

/** Whether `path` sits inside a git work tree. */
export function inGitRepo(dir: string): boolean {
  try {
    return spawnSync("git", ["rev-parse", "--is-inside-work-tree"], { cwd: dir, stdio: "ignore" }).status === 0;
  } catch {
    return false;
  }
}

/** true/false when git can tell, undefined outside a repo or without git. Works for files that don't exist yet. */
export function gitIgnored(path: string): boolean | undefined {
  try {
    const status = spawnSync("git", ["check-ignore", "-q", path], { cwd: dirname(path), stdio: "ignore" }).status;
    return status === 0 ? true : status === 1 ? false : undefined;
  } catch {
    return undefined;
  }
}
