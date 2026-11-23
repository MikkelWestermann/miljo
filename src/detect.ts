import { existsSync, readdirSync, readFileSync } from "node:fs";
import { basename, delimiter, join } from "node:path";
import { parseDotenv } from "./dotenv";
import { inGitRepo } from "./git";

/** What the setup wizard knows about the project before asking anything. */
export interface Detection {
  cwd: string;
  projectName: string;
  framework?: Framework;
  packageManager: PackageManager;
  packageJson?: { path: string; scripts: Record<string, string>; hasMiljo: boolean };
  envFiles: { file: string; count: number; encrypted: boolean; template: boolean }[];
  git: boolean;
  clis: Record<"aws" | "gcloud" | "az" | "op", boolean>;
}

export interface Framework {
  name: string;
  /** Any of these dependencies means the project uses it. */
  deps: string[];
  /** Env files the framework loads on its own (an encrypted file with one of these names would hand it ciphertext). */
  autoloads: string[];
  /** One-line advice shown at the end of setup. */
  note?: string;
}

export type PackageManager = "bun" | "pnpm" | "yarn" | "npm";

const VITE_FILES = [".env", ".env.local", ".env.development", ".env.development.local", ".env.production", ".env.production.local"];

/** Order matters: meta-frameworks before the bundler they build on. */
const FRAMEWORKS: Framework[] = [
  {
    name: "Next.js",
    deps: ["next"],
    autoloads: [".env", ".env.local", ".env.development", ".env.development.local", ".env.production", ".env.production.local", ".env.test"],
    note: "NEXT_PUBLIC_* values are inlined into the browser bundle: keep secrets out of them. Run `next build` through mlj too if the build needs secrets.",
  },
  {
    name: "Nuxt",
    deps: ["nuxt"],
    autoloads: [".env"],
    note: "NUXT_* variables override runtimeConfig; NUXT_PUBLIC_* ones reach the browser.",
  },
  {
    name: "SvelteKit",
    deps: ["@sveltejs/kit"],
    autoloads: VITE_FILES,
    note: "Read secrets with $env/dynamic/private or $env/static/private; PUBLIC_* values reach the browser.",
  },
  {
    name: "Astro",
    deps: ["astro"],
    autoloads: VITE_FILES,
    note: "PUBLIC_* values reach the browser; everything else stays on the server.",
  },
  {
    name: "React Router / Remix",
    deps: ["@react-router/dev", "@remix-run/dev"],
    autoloads: VITE_FILES,
    note: "Server code reads process.env; only VITE_* values reach the browser.",
  },
  {
    name: "Expo",
    deps: ["expo"],
    autoloads: [".env", ".env.local", ".env.development", ".env.production"],
    note: "EXPO_PUBLIC_* values are inlined into the app bundle: never put secrets there.",
  },
  {
    name: "NestJS",
    deps: ["@nestjs/core"],
    autoloads: [],
  },
  {
    name: "Vite",
    deps: ["vite"],
    autoloads: VITE_FILES,
    note: "Only VITE_* values reach client code through import.meta.env, and those are public.",
  },
];

/** Commands worth running through mlj when they start a script. */
const RUNNERS = new Set([
  "next",
  "vite",
  "nuxt",
  "nuxi",
  "astro",
  "react-router",
  "remix",
  "expo",
  "nest",
  "node",
  "tsx",
  "ts-node",
  "nodemon",
  "bun",
  "wrangler",
  "vitest",
  "jest",
  "playwright",
]);

export function detect(cwd: string): Detection {
  const pkgPath = join(cwd, "package.json");
  let pkg: any;
  try {
    pkg = existsSync(pkgPath) ? JSON.parse(readFileSync(pkgPath, "utf8")) : undefined;
  } catch {
    pkg = undefined;
  }
  const deps = new Set(Object.keys({ ...pkg?.dependencies, ...pkg?.devDependencies }));
  const framework = FRAMEWORKS.find((f) => f.deps.some((d) => deps.has(d)));

  const envFiles = readdirSync(cwd)
    .filter((f) => /^\.env(\..+)?$/.test(f))
    .sort()
    .map((file) => {
      const text = readFileSync(join(cwd, file), "utf8");
      return {
        file,
        count: Object.keys(parseDotenv(text)).length,
        encrypted: /^#miljo \{/m.test(text),
        template: /\.(example|sample|template|dist|defaults)$/.test(file),
      };
    });

  return {
    cwd,
    projectName: (typeof pkg?.name === "string" ? pkg.name.replace(/^@/, "").replace(/\//g, "-") : "") || basename(cwd),
    framework,
    packageManager: packageManager(cwd, pkg),
    packageJson: pkg
      ? { path: pkgPath, scripts: { ...pkg.scripts }, hasMiljo: deps.has("miljo") }
      : undefined,
    envFiles,
    git: inGitRepo(cwd),
    clis: { aws: onPath("aws"), gcloud: onPath("gcloud"), az: onPath("az"), op: onPath("op") },
  };
}

function packageManager(cwd: string, pkg: any): PackageManager {
  const has = (f: string) => existsSync(join(cwd, f));
  if (has("bun.lock") || has("bun.lockb")) return "bun";
  if (has("pnpm-lock.yaml")) return "pnpm";
  if (has("yarn.lock")) return "yarn";
  if (has("package-lock.json")) return "npm";
  const declared = typeof pkg?.packageManager === "string" ? pkg.packageManager.split("@")[0] : "";
  return ["bun", "pnpm", "yarn"].includes(declared) ? declared : "npm";
}

function onPath(command: string): boolean {
  const exts = process.platform === "win32" ? (process.env.PATHEXT ?? ".EXE;.CMD;.BAT").split(";") : [""];
  return (process.env.PATH ?? "")
    .split(delimiter)
    .some((dir) => dir && exts.some((ext) => existsSync(join(dir, command + ext))));
}

export interface ScriptCandidate {
  name: string;
  command: string;
  /** The script run through mlj. */
  withMiljo: string;
  /** Can't be prefixed safely (pipes, &&, ...): mlj runs one command, not a shell line. */
  compound: boolean;
}

/** `PORT=3001 next dev`: leading assignments are shell syntax, not a program, so mlj goes after them. */
const ASSIGNMENTS = /^((?:[A-Za-z_]\w*=(?:"[^"]*"|'[^']*'|[^\s"'])*\s+)*)(.*)$/s;

/** package.json scripts that start an app or tool that may need the env. */
export function scriptCandidates(scripts: Record<string, string>): ScriptCandidate[] {
  return Object.entries(scripts)
    .map(([name, command]) => {
      const [, assignments = "", program = ""] = ASSIGNMENTS.exec(command.trim())!;
      return { name, command, assignments, program };
    })
    .filter(({ name, program }) => {
      const first = program.split(/\s+/)[0] ?? "";
      return first !== "mlj" && first !== "miljo" && (RUNNERS.has(first) || name === "dev");
    })
    .map(({ name, command, assignments, program }) => ({
      name,
      command,
      withMiljo: `${assignments}mlj ${program}`,
      compound: /[&|;<>]|\$\(/.test(command),
    }));
}

export function installCommand(pm: PackageManager): string {
  return { bun: "bun add -d miljo", pnpm: "pnpm add -D miljo", yarn: "yarn add -D miljo", npm: "npm i -D miljo" }[pm];
}

export function runScriptCommand(pm: PackageManager, script: string): string {
  return pm === "npm" ? `npm run ${script}` : `${pm} ${pm === "bun" ? "run " : ""}${script}`;
}
