import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { CONFIG_FILE, loadConfig, resolveContext, type ConfigFile, type KmsConfig } from "./config";
import { detect, installCommand, runScriptCommand, scriptCandidates, type Detection } from "./detect";
import { parseDotenv, parseEntries } from "./dotenv";
import { EnvFile, isEncrypted } from "./envfile";
import { MiljoError } from "./errors";
import { gitIgnored } from "./git";
import {
  accessHint,
  askAwsKey,
  askAzureKey,
  askGcpKey,
  askOnePasswordKey,
  createKey,
  deriveNewKey,
  describeNewKey,
  keyCommands,
  type KeyChoice,
  type NewKey,
} from "./keys";
import { ENVIRONMENT_RE, NAME_RE, PROJECT_RE } from "./names";
import { describeKms } from "./providers";
import { formatArgv } from "./shell";
import { dim, style, type Asker, type Out } from "./ui";
import { dataKey, encryptValue, readEnvFile, unlock, writeEnvFile } from "./vault";

const bold = (s: string) => style("1", s);
const ok = (s: string) => `${style("32", "✔")} ${s}`;
const list = (names: string[], max = 6) => (names.length > max ? `${names.slice(0, max).join(", ")}, …` : names.join(", "));

/** Providers the wizard can list or create keys for, given their CLI. */
const GUIDED = {
  aws: { label: "AWS KMS", cli: "aws", ask: askAwsKey },
  gcp: { label: "Google Cloud KMS", cli: "gcloud", ask: askGcpKey },
  azure: { label: "Azure Key Vault", cli: "az", ask: askAzureKey },
  "1password": { label: "1Password", cli: "op", ask: askOnePasswordKey },
} as const;

/** Asked for when the key already exists and the CLI couldn't list it. */
const KEY_FORMATS = {
  aws: { question: "KMS key ARN", example: "arn:aws:kms:<region>:<account>:key/<id>", pattern: /^arn:aws[\w-]*:kms:[a-z0-9-]+:\d{12}:(key|alias)\/\S+$/ },
  gcp: {
    question: "Key resource name",
    example: "projects/<project>/locations/<location>/keyRings/<ring>/cryptoKeys/<key>",
    pattern: /^projects\/[^/]+\/locations\/[^/]+\/keyRings\/[^/]+\/cryptoKeys\/[^/]+$/,
  },
  azure: { question: "Key identifier", example: "https://<vault>.vault.azure.net/keys/<name>", pattern: /^https:\/\/[^/]+\/keys\/[\w-]+(\/[\w-]+)?\/?$/ },
};

/** Everything the wizard decided, before anything is written. */
interface Plan {
  config: ConfigFile;
  /** Created at apply time; config.kms is filled in from it. */
  newKey?: NewKey;
  environment: string;
  envFile: string;
  source?: string;
  shared: Record<string, string>;
  localFile?: string;
  personal: string[];
  gitignore: string[];
  scripts: { name: string; from: string; to: string }[];
}

/**
 * Interactive `mlj init`: detect the project, ask a few questions, show the
 * plan, then apply it. Nothing is written until the plan is confirmed, and
 * .env.local is only trimmed after the shared file is encrypted and verified.
 */
export async function runWizard(cwd: string, ask: Asker, out: Out = (t) => process.stderr.write(t)): Promise<void> {
  if (existsSync(join(cwd, CONFIG_FILE))) throw new MiljoError(`${CONFIG_FILE} already exists`, "add environments with `mlj envs add <name>`");
  const d = detect(cwd);
  printDetection(d, out);

  const project = await ask.text("Project name", {
    default: d.projectName,
    validate: (v) => (PROJECT_RE.test(v) ? undefined : "use letters, numbers and . _ - @ /"),
  });

  const { kms, newKey } = await askKey(d, ask, project, out);

  const environment = await ask.text("Name of the shared environment", {
    default: "dev",
    hint: "It's stored as .env.<name>, encrypted, and committed to git.",
    validate: (v) => (ENVIRONMENT_RE.test(v) ? undefined : "use letters, numbers, . _ -"),
  });
  const envFile = `.env.${environment}`;
  if (d.framework?.autoloads.includes(envFile)) {
    out(
      `  ${style("33", "!")} ${d.framework.name} loads ${envFile} by itself. Through mlj that's fine, but anything started\n` +
        `    without mlj would see encrypted:… strings. A name like "dev" avoids that.\n`,
    );
    if (!(await ask.confirm(`Use ${envFile} anyway?`, false))) {
      out("\n");
      return runWizard(cwd, ask, out);
    }
  }

  // Values to start from.
  const candidates = d.envFiles.filter((f) => !f.encrypted && !f.template && f.file !== envFile && f.count > 0);
  let source: string | undefined;
  if (candidates.length) {
    const preferred = candidates.find((f) => f.file === ".env.local")?.file ?? candidates[0]!.file;
    source =
      (await ask.select(
        `Import existing values into ${envFile}?`,
        [...candidates.map((f) => ({ value: f.file, label: f.file, hint: `${f.count} value${f.count === 1 ? "" : "s"}` })), { value: "", label: "No, start empty" }],
        preferred,
      )) || undefined;
  }
  const sourceValues = source ? parseDotenv(readFileSync(join(cwd, source), "utf8")) : {};
  const badName = Object.keys(sourceValues).find((n) => !NAME_RE.test(n));
  if (badName) throw new MiljoError(`${source}: invalid variable name "${badName}"`);

  // Personal overrides.
  let localFile: string | undefined;
  if (await ask.confirm(`Keep a personal, git-ignored .env.local whose values override ${envFile} on your machine?`, true)) {
    localFile = await ask.text("Personal overrides file", {
      default: ".env.local",
      validate: (v) => (v === envFile ? `must differ from ${envFile}` : /^[\w./-]+$/.test(v) ? undefined : "not a valid file name"),
    });
  }

  let personal: string[] = [];
  if (source && source === localFile) {
    const names = Object.keys(sourceValues);
    out(`  ${dim(`${source} has: ${names.join(", ")}`)}\n`);
    const answer = await ask.text(`Which of these are personal to you and should stay only in ${source}?`, {
      default: "",
      hint: "Comma-separated names, or press Enter if they are all shared with the team.",
      validate: (v) => {
        const unknown = splitNames(v).filter((n) => !names.includes(n));
        return unknown.length ? `not in ${source}: ${unknown.join(", ")}` : undefined;
      },
    });
    personal = splitNames(answer);
  }
  const shared = Object.fromEntries(Object.entries(sourceValues).filter(([n]) => !personal.includes(n)));

  // package.json scripts.
  const scripts: Plan["scripts"] = [];
  for (const c of scriptCandidates(d.packageJson?.scripts ?? {})) {
    if (c.compound) {
      out(`  ${dim(`skipping "${c.name}" (${c.command}): it chains commands, so prefix the part that needs secrets yourself`)}\n`);
      continue;
    }
    if (await ask.confirm(`Run the "${c.name}" script through miljo?  ${dim(`${c.command}  →  mlj ${c.command}`)}`, c.name === "dev")) {
      scripts.push({ name: c.name, from: c.command, to: `mlj ${c.command}` });
    }
  }

  // .gitignore: the encrypted file must be committed, the personal one never.
  const gitignore: string[] = [];
  if (d.git) {
    if (gitIgnored(join(cwd, envFile))) gitignore.push(`!${envFile}`);
    if (localFile && gitIgnored(join(cwd, localFile)) === false) gitignore.push(localFile);
  }

  const config: ConfigFile = {
    project,
    ...(kms ? { kms } : {}),
    ...(environment !== "dev" ? { defaultEnvironment: environment } : {}),
    ...(localFile ? { environments: { [environment]: { localOverrides: localFile } } } : {}),
  };
  const plan: Plan = { config, newKey, environment, envFile, source, shared, localFile, personal, gitignore, scripts };

  printPlan(plan, d, out);
  if (!(await ask.confirm("Apply these changes?", true))) {
    out(`${dim("Nothing was changed.")}\n`);
    return;
  }
  await apply(plan, d, out);
}

function splitNames(input: string): string[] {
  return [...new Set(input.split(/[\s,]+/).filter(Boolean))];
}

function printDetection(d: Detection, out: Out) {
  const yes = (b: boolean, name: string) => (b ? style("32", name) : dim(name));
  const rows: [string, string][] = [
    ["project", [d.framework?.name ?? (d.packageJson ? "Node.js" : "no package.json"), d.packageJson ? d.packageManager : "", d.git ? "git" : "no git repo"].filter(Boolean).join(" · ")],
    ["env files", d.envFiles.length ? d.envFiles.map((f) => `${f.file}${f.encrypted ? " (miljo)" : f.template ? " (template)" : ` (${f.count})`}`).join(", ") : "none"],
    ["cloud CLIs", [yes(d.clis.aws, "aws"), yes(d.clis.gcloud, "gcloud"), yes(d.clis.az, "az"), yes(d.clis.op, "op")].join("  ")],
  ];
  out(`\n${bold("miljo setup")}  ${dim("share your dev env through git, encrypted with your own KMS")}\n\n`);
  for (const [k, v] of rows) out(`  ${dim(k.padEnd(11))}${v}\n`);
  out("\n");
}

async function askKey(d: Detection, ask: Asker, project: string, out: Out): Promise<KeyChoice> {
  const guided = Object.entries(GUIDED) as [keyof typeof GUIDED, (typeof GUIDED)[keyof typeof GUIDED]][];
  const provider = await ask.select<keyof typeof GUIDED | "command">(
    "Where should the encryption key live? Whoever can use it can decrypt the env.",
    [
      ...guided.map(([value, g]) => ({ value, label: g.label, hint: d.clis[g.cli] ? `${g.cli} CLI found` : undefined })),
      { value: "command", label: "Custom command", hint: "Vault, Doppler, Bitwarden, anything that prints a secret" },
    ],
    guided.find(([, g]) => d.clis[g.cli])?.[0] ?? "aws",
  );

  if (provider === "command") {
    const keyCommand = await ask.text("Command that prints the shared secret", {
      hint: "e.g. vault kv get -field=key secret/miljo, or doppler secrets get MILJO_KEY --plain",
      validate: (v) => (v ? undefined : "required"),
    });
    return { kms: { provider: "command", keyCommand } };
  }

  // With the provider's CLI we can list existing keys or create one.
  const { cli } = GUIDED[provider];
  const picked = d.clis[cli] ? await GUIDED[provider].ask(ask, project, out) : undefined;
  if (picked) return picked;
  const create = d.clis[cli] ? undefined : `No key yet? Install the ${cli} CLI and rerun \`mlj init\` to create one.`;

  if (provider === "1password") {
    const ref = await ask.text("1Password secret reference", {
      default: `op://Engineering/miljo ${project}/password`,
      hint: create ?? "A password item in a vault the team shares. Everyone with access to it can decrypt.",
      validate: (v) => (v.startsWith("op://") ? undefined : "expected op://<vault>/<item>/<field>"),
    });
    return { kms: { provider: "command", keyCommand: `op read "${ref}"` } };
  }
  const format = KEY_FORMATS[provider];
  const key = await ask.text(format.question, {
    hint: create,
    validate: (v) => (format.pattern.test(v) ? undefined : `expected ${format.example}`),
  });
  return { kms: { provider, key } };
}

function printPlan(p: Plan, d: Detection, out: Out) {
  const rows: [string, string][] = [];
  if (p.newKey) rows.push(["new key", describeNewKey(p.newKey)]);
  rows.push([CONFIG_FILE, `project ${p.config.project}, ${p.newKey ? "using the new key" : `key ${describeKms(p.config.kms!)}`}`]);
  const sharedNames = Object.keys(p.shared);
  const existing = d.envFiles.find((f) => f.file === p.envFile && !f.encrypted && f.count > 0);
  const actions = [
    ...(existing ? [`encrypt its ${existing.count} values in place`] : []),
    ...(sharedNames.length ? [`encrypt ${sharedNames.length} from ${p.source}: ${list(sharedNames)}`] : []),
  ];
  rows.push([p.envFile, actions.length ? actions.join("; ") : "create it (empty), ready for `mlj set`"]);
  if (p.localFile) {
    if (p.source === p.localFile) {
      rows.push([p.localFile, p.personal.length ? `keep only your ${list(p.personal)}; the rest now live in ${p.envFile}` : `empty it: everything now lives in ${p.envFile}`]);
    } else rows.push([p.localFile, `your overrides for ${p.environment} (not committed)`]);
  }
  if (p.gitignore.length) rows.push([".gitignore", `add ${p.gitignore.join(", ")}`]);
  for (const s of p.scripts) rows.push(["package.json", `"${s.name}": ${s.to}`]);
  const width = Math.max(...rows.map(([f]) => f.length)) + 2;
  out(`\n${bold("Plan")}\n`);
  for (const [file, what] of rows) out(`  ${file.padEnd(width)}${dim(what)}\n`);
  if (p.newKey) {
    out(`\n  ${dim("The key is created with your own CLI login:")}\n`);
    for (const argv of keyCommands(p.newKey)) out(`  ${dim(`$ ${formatArgv(argv)}`)}\n`);
  }
  if (!d.git) out(`  ${style("33", "!")} ${dim("not a git repo: make sure your .gitignore keeps the personal file out of git")}\n`);
  out("\n");
}

async function apply(p: Plan, d: Detection, out: Out) {
  const cwd = d.cwd;
  if (p.newKey) {
    let kms: KmsConfig;
    try {
      kms = await createKey(p.newKey);
    } catch (err) {
      out(`${style("31", "✖")} could not create the key: ${errorText(err)}\n`);
      out(`  Nothing was changed. Fix the above and rerun \`mlj init\`, or choose an existing key.\n`);
      process.exitCode = 1;
      return;
    }
    p.config = { project: p.config.project, kms, ...p.config };
    out(ok(`created the key\n`));
  }
  writeFileSync(join(cwd, CONFIG_FILE), `${JSON.stringify(p.config, null, 2)}\n`);
  out(ok(`wrote ${CONFIG_FILE}\n`));

  // Encrypt and prove the key round-trips before touching anyone's plaintext.
  const ctx = resolveContext(loadConfig({ cwd }), p.environment);
  try {
    const file = readEnvFile(ctx) ?? new EnvFile();
    const { key, created } = await dataKey(ctx, file);
    for (const [name, value] of file.vars()) if (!isEncrypted(value)) file.set(name, encryptValue(ctx, key, name, value));
    for (const [name, value] of Object.entries(p.shared)) file.set(name, encryptValue(ctx, key, name, value));
    await unlock(ctx, file.meta!);
    writeEnvFile(ctx, file, { newlyEncrypted: created && p.gitignore.length === 0 });
    out(ok(`encrypted ${p.envFile} and checked that the key can decrypt it again\n`));
  } catch (err) {
    out(`${style("31", "✖")} could not use the key: ${errorText(err)}\n`);
    out(`  ${CONFIG_FILE} is saved; nothing else was changed. Once you have access, run:\n`);
    out(`    ${p.source ? `mlj import ${p.source}` : "mlj set NAME"}\n`);
    process.exitCode = 1;
    return;
  }

  if (p.localFile && p.source === p.localFile) {
    trimLocalFile(join(cwd, p.localFile), Object.keys(p.shared), p.envFile);
    out(ok(`${p.localFile} now only holds your personal values${p.personal.length ? ` (${list(p.personal)})` : ""}\n`));
  }

  if (p.gitignore.length) {
    const path = join(cwd, ".gitignore");
    const before = existsSync(path) ? readFileSync(path, "utf8") : "";
    const block = `${before && !before.endsWith("\n") ? "\n" : ""}${before ? "\n" : ""}# miljo: commit the encrypted env, never the personal overrides\n${p.gitignore.join("\n")}\n`;
    writeFileSync(path, before + block);
    out(ok(`updated .gitignore\n`));
  }

  if (p.scripts.length && d.packageJson) {
    const text = readFileSync(d.packageJson.path, "utf8");
    const pkg = JSON.parse(text);
    for (const s of p.scripts) pkg.scripts[s.name] = s.to;
    const indent = /^([ \t]+)"/m.exec(text)?.[1] ?? "  ";
    writeFileSync(d.packageJson.path, `${JSON.stringify(pkg, null, indent)}\n`);
    out(ok(`updated package.json scripts: ${p.scripts.map((s) => s.name).join(", ")}\n`));
  }

  if (p.source && p.source !== p.localFile) {
    out(`  ${dim(`${p.source} is unchanged: delete it once you've checked \`mlj ls\`, or keep it out of git`)}\n`);
  }
  printNext(p, d, out);
}

function errorText(err: unknown): string {
  return err instanceof MiljoError ? `${err.message}${err.hint ? `\n    hint: ${err.hint}` : ""}` : String(err);
}

/** Remove the now-shared values from the personal file, keep everything else (comments included). */
function trimLocalFile(path: string, sharedNames: string[], envFile: string) {
  const entries = parseEntries(readFileSync(path, "utf8")).filter((e) => e.kind !== "var" || !sharedNames.includes(e.name));
  const note = `# Personal overrides for this machine (not committed). Shared values live in ${envFile}: use \`mlj set NAME\`.`;
  const lines = entries.map((e) => e.raw);
  while (lines.length && !lines.at(-1)!.trim()) lines.pop();
  writeFileSync(path, `${[note, ...lines.filter((l) => l !== note)].join("\n")}\n`);
}

function printNext(p: Plan, d: Detection, out: Out) {
  const pm = d.packageManager;
  const kms = p.config.kms!;
  const changed = [CONFIG_FILE, p.envFile, ...(p.gitignore.length ? [".gitignore"] : []), ...(p.scripts.length ? ["package.json"] : [])];
  const runDev = p.scripts.some((s) => s.name === "dev") ? runScriptCommand(pm, "dev") : "mlj <your dev command>";

  out(`\n${bold("Next")}\n`);
  if (d.packageJson && !d.packageJson.hasMiljo) out(`  ${installCommand(pm)}\n`);
  out(`  git add ${changed.join(" ")} && git commit -m "Share dev env with miljo"\n`);
  out(`\n${bold("Your teammates")} need\n`);
  for (const line of accessHint(kms)) out(`  ${line}\n`);
  out(`then run\n  git pull && ${d.packageJson ? `${pm} install && ` : ""}${runDev}\n`);

  const daily: [string, string][] = [["mlj set NAME", `add or change a shared value in ${p.envFile}`]];
  if (p.localFile) daily.push([p.localFile, "your own overrides; mlj shows which ones it applied"]);
  daily.push(
    deriveNewKey(kms, p.config.project!, "prod")
      ? ["mlj envs add prod --new-key", "another environment with its own key, so you choose who can read it"]
      : ["mlj envs add staging", "another environment, optionally with its own key (--provider/--key)"],
  );
  const width = Math.max(...daily.map(([c]) => c.length)) + 2;
  out(`\n${bold("Day to day")}\n`);
  for (const [command, what] of daily) out(`  ${command.padEnd(width)}${dim(what)}\n`);
  if (d.framework?.note) out(`\n${dim(`${d.framework.name}: ${d.framework.note}`)}\n`);
  out("\n");
}
