import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { CONFIG_FILE, DEFAULT_FILE, nameFor, ONE_PASSWORD_REF, PROJECT_RE, type ConfigFile, type Context, type KmsConfig } from "./config";
import { detect, scriptCandidates, type Detection } from "./detect";
import { parseEntries } from "./dotenv";
import { EnvFile, isEncrypted } from "./envfile";
import { MiljoError } from "./errors";
import { accessHint, createKey, describeNewKey, keyCommands, slug, type NewKey } from "./keys";
import { describeKms } from "./providers";
import { capture, formatArgv, gitIgnored } from "./shell";
import { dim, style, type Asker, type Out } from "./ui";
import { dataKey, encryptValue, readEnvFile, unlock, writeEnvFile } from "./vault";

const bold = (s: string) => style("1", s);
const ok = (s: string) => `${style("32", "✔")} ${s}\n`;
const list = (names: string[], max = 6) => (names.length > max ? `${names.slice(0, max).join(", ")}, …` : names.join(", "));

/** An existing key, or one to create once the plan is approved. */
type KeyChoice = { kms: KmsConfig; newKey?: never } | { newKey: NewKey; kms?: never };

/** Everything the wizard decided, before anything is written. */
type Plan = KeyChoice & {
  project: string;
  envFile: string;
  /** File whose values are imported into envFile. */
  source?: string;
  shared: Record<string, string>;
  localFile?: string;
  /** Values that stay only in localFile (when it's also the source). */
  personal: string[];
  gitignore: string[];
  scripts: { name: string; to: string }[];
};

/**
 * Interactive `mlj init`: detect the project, ask a few questions, show the
 * plan, then apply it. Nothing is written until the plan is confirmed, and
 * .env.local is only trimmed after the shared file is encrypted and verified.
 */
export async function runWizard(cwd: string, ask: Asker, out: Out = (t) => process.stderr.write(t)): Promise<void> {
  const d = detect(cwd);
  const done = d.envFiles.find((f) => f.encrypted);
  if (done) throw new MiljoError(`${done.file} is already encrypted with miljo`, "add values with `mlj set NAME`, or start another file with `mlj set NAME -f <file>`");

  const found = (b: boolean, name: string) => (b ? style("32", name) : dim(name));
  out(`\n${bold("miljo setup")}  ${dim("share your dev env through git, encrypted with your own KMS")}\n\n`);
  out(`  ${dim("project    ")}${[d.framework?.name ?? (d.packageJson ? "Node.js" : "no package.json"), d.packageJson ? d.packageManager : "", d.git ? "git" : "no git repo"].filter(Boolean).join(" · ")}\n`);
  out(`  ${dim("env files  ")}${d.envFiles.map((f) => `${f.file} (${f.encrypted ? "miljo" : f.template ? "template" : f.count})`).join(", ") || "none"}\n`);
  out(`  ${dim("cloud CLIs ")}${[found(d.clis.aws, "aws"), found(d.clis.gcloud, "gcloud"), found(d.clis.az, "az"), found(d.clis.op, "op")].join("  ")}\n\n`);

  const project = await ask.text("Project name", {
    default: d.projectName,
    validate: (v) => (PROJECT_RE.test(v) ? undefined : "use letters, numbers and . _ - @ /"),
  });
  const key = await askKey(d, ask, project, out);

  let envFile: string;
  for (;;) {
    envFile = await ask.text("Encrypted env file", {
      default: DEFAULT_FILE,
      hint: "It's encrypted and committed to git. Variable names stay readable.",
      validate: (v) => (/^\.env[\w.-]*$/.test(v) && v !== ".env.example" ? undefined : "a name like .env.dev"),
    });
    if (!d.framework?.autoloads.includes(envFile)) break;
    out(
      `  ${style("33", "!")} ${d.framework.name} loads ${envFile} by itself. Through mlj that's fine, but anything started\n` +
        `    without mlj would see encrypted:… strings. A name like ${DEFAULT_FILE} avoids that.\n`,
    );
    if (await ask.confirm(`Use ${envFile} anyway?`, false)) break;
  }

  const candidates = d.envFiles.filter((f) => !f.encrypted && !f.template && f.file !== envFile && f.count > 0);
  const source = candidates.length
    ? (await ask.select(
        `Import existing values into ${envFile}?`,
        [...candidates.map((f) => ({ value: f.file, label: f.file, hint: `${f.count} value${f.count === 1 ? "" : "s"}` })), { value: "", label: "No, start empty" }],
        candidates.find((f) => f.file === ".env.local")?.file ?? candidates[0]!.file,
      )) || undefined
    : undefined;
  const sourceValues = source ? Object.fromEntries(EnvFile.parse(readFileSync(join(cwd, source), "utf8"), source).vars()) : {};

  const localFile = (await ask.confirm(`Keep a personal, git-ignored .env.local whose values override ${envFile} on your machine?`, true))
    ? await ask.text("Personal overrides file", {
        default: ".env.local",
        validate: (v) => (v === envFile ? `must differ from ${envFile}` : /^[\w./-]+$/.test(v) ? undefined : "not a valid file name"),
      })
    : undefined;

  let personal: string[] = [];
  if (source && source === localFile) {
    const names = Object.keys(sourceValues);
    const split = (input: string) => [...new Set(input.split(/[\s,]+/).filter(Boolean))];
    out(`  ${dim(`${source} has: ${names.join(", ")}`)}\n`);
    const answer = await ask.text(`Which of these are personal to you and should stay only in ${source}?`, {
      default: "",
      hint: "Comma-separated names, or press Enter if they are all shared with the team.",
      validate: (v) => {
        const unknown = split(v).filter((n) => !names.includes(n));
        return unknown.length ? `not in ${source}: ${unknown.join(", ")}` : undefined;
      },
    });
    personal = split(answer);
  }
  const shared = Object.fromEntries(Object.entries(sourceValues).filter(([n]) => !personal.includes(n)));

  const scripts: Plan["scripts"] = [];
  for (const c of scriptCandidates(d.packageJson?.scripts ?? {})) {
    if (c.compound) {
      out(`  ${dim(`skipping "${c.name}" (${c.command}): it chains commands, so prefix the part that needs secrets yourself`)}\n`);
    } else if (await ask.confirm(`Run the "${c.name}" script through miljo?  ${dim(`${c.command}  →  ${c.withMiljo}`)}`, c.name === "dev")) {
      scripts.push({ name: c.name, to: c.withMiljo });
    }
  }

  // The encrypted file must be committed, the personal one never.
  const gitignore: string[] = [];
  if (d.git && gitIgnored(join(cwd, envFile))) gitignore.push(`!${envFile}`);
  if (d.git && localFile && gitIgnored(join(cwd, localFile)) === false) gitignore.push(localFile);

  const plan: Plan = { ...key, project, envFile, source, shared, localFile, personal, gitignore, scripts };
  printPlan(plan, d, out);
  if (!(await ask.confirm("Apply these changes?", true))) return out(`${dim("Nothing was changed.")}\n`);
  await apply(plan, d, out);
}

/** miljo.json is only written for what can't live in the env file: a custom command, the overrides file, a non-default file name. */
function configFor(p: Plan, kms?: KmsConfig): ConfigFile | undefined {
  const config: ConfigFile = {
    ...(p.envFile !== DEFAULT_FILE ? { file: p.envFile } : {}),
    ...(kms?.provider === "command" ? { kms } : {}),
    ...(p.localFile ? { local: p.localFile } : {}),
  };
  return Object.keys(config).length ? config : undefined;
}

function printPlan(p: Plan, d: Detection, out: Out) {
  const rows: [string, string][] = [];
  if (p.newKey) rows.push(["new key", describeNewKey(p.newKey)]);
  const config = configFor(p, p.kms);
  if (config) rows.push([CONFIG_FILE, Object.keys(config).join(", ")]);
  const sharedNames = Object.keys(p.shared);
  const existing = d.envFiles.find((f) => f.file === p.envFile && !f.encrypted && f.count > 0);
  const actions = [
    ...(existing ? [`encrypt its ${existing.count} values in place`] : []),
    ...(sharedNames.length ? [`encrypt ${sharedNames.length} from ${p.source}: ${list(sharedNames)}`] : []),
  ];
  const key = p.newKey ? "the new key" : describeKms(p.kms);
  rows.push([p.envFile, `${actions.join("; ") || "create it (empty), ready for `mlj set`"}, with ${key}`]);
  if (p.localFile && p.source === p.localFile) {
    rows.push([p.localFile, p.personal.length ? `keep only your ${list(p.personal)}; the rest now live in ${p.envFile}` : `empty it: everything now lives in ${p.envFile}`]);
  } else if (p.localFile) {
    rows.push([p.localFile, `your overrides for ${p.envFile} (not committed)`]);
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
  const kms = p.kms ?? (await createKey(p.newKey));
  if (p.newKey) out(ok("created the key"));
  const config = configFor(p, kms);
  if (config) {
    writeFileSync(join(d.cwd, CONFIG_FILE), `${JSON.stringify(config, null, 2)}\n`);
    out(ok(`wrote ${CONFIG_FILE}`));
  }

  if (p.gitignore.length) {
    const path = join(d.cwd, ".gitignore");
    const before = existsSync(path) ? readFileSync(path, "utf8") : "";
    const separator = before ? (before.endsWith("\n") ? "\n" : "\n\n") : "";
    writeFileSync(path, `${before}${separator}# miljo: commit the encrypted env, never the personal overrides\n${p.gitignore.join("\n")}\n`);
    out(ok("updated .gitignore"));
  }

  // Encrypt and prove the key round-trips before touching anyone's plaintext.
  const ctx: Context = {
    file: join(d.cwd, p.envFile),
    project: p.project,
    name: nameFor(p.envFile),
    kms,
    local: p.localFile && join(d.cwd, p.localFile),
    root: d.cwd,
  };
  const file = readEnvFile(ctx) ?? new EnvFile();
  try {
    const key = await dataKey(ctx, file);
    for (const [name, value] of file.vars()) if (!isEncrypted(value)) file.set(name, encryptValue(ctx, key, name, value));
    for (const [name, value] of Object.entries(p.shared)) file.set(name, encryptValue(ctx, key, name, value));
    await unlock(ctx, file.meta!, { pair: false });
  } catch (err) {
    if (!(err instanceof MiljoError)) throw err;
    throw new MiljoError(
      `could not use the key: ${err.message}`,
      `your env files are untouched. Once you have access, run \`mlj init\` again${p.newKey ? ` and choose the key that was just created (${describeKms(kms)})` : ""}`,
    );
  }
  writeEnvFile(ctx, file);
  out(ok(`encrypted ${p.envFile} and checked that the key can decrypt it again`));

  if (p.localFile && p.source === p.localFile) {
    // Remove the now-shared values from the personal file, keep everything else (comments included).
    const path = join(d.cwd, p.localFile);
    const note = `# Personal overrides for this machine (not committed). Shared values live in ${p.envFile}: use \`mlj set NAME\`.`;
    const lines = parseEntries(readFileSync(path, "utf8"))
      .filter((e) => (e.kind !== "var" || !(e.name in p.shared)) && e.raw !== note)
      .map((e) => e.raw);
    while (lines.length && !lines.at(-1)!.trim()) lines.pop();
    writeFileSync(path, `${[note, ...lines].join("\n")}\n`);
    out(ok(`${p.localFile} now only holds your personal values${p.personal.length ? ` (${list(p.personal)})` : ""}`));
  }

  if (p.scripts.length && d.packageJson) {
    const text = readFileSync(d.packageJson.path, "utf8");
    const pkg = JSON.parse(text);
    for (const s of p.scripts) pkg.scripts[s.name] = s.to;
    writeFileSync(d.packageJson.path, `${JSON.stringify(pkg, null, /^([ \t]+)"/m.exec(text)?.[1] ?? "  ")}\n`);
    out(ok(`updated package.json scripts: ${p.scripts.map((s) => s.name).join(", ")}`));
  }

  if (p.source && p.source !== p.localFile) {
    out(`  ${dim(`${p.source} is unchanged: delete it once you've checked \`mlj ls\`, or keep it out of git`)}\n`);
  }

  // What to do next.
  const pm = d.packageManager;
  const changed = [p.envFile, ...(config ? [CONFIG_FILE] : []), ...(p.gitignore.length ? [".gitignore"] : []), ...(p.scripts.length ? ["package.json"] : [])];
  const runDev = !p.scripts.some((s) => s.name === "dev") ? "mlj <your dev command>" : pm === "npm" || pm === "bun" ? `${pm} run dev` : `${pm} dev`;
  out(`\n${bold("Next")}\n`);
  if (d.packageJson && !d.packageJson.hasMiljo) out(`  ${pm === "npm" ? "npm i -D" : pm === "bun" ? "bun add -d" : `${pm} add -D`} mlj-cli\n`);
  out(`  git add ${changed.join(" ")} && git commit -m "Share dev env with miljo"\n`);
  out(`\n${bold("Your teammates")} need\n`);
  for (const line of accessHint(kms)) out(`  ${line}\n`);
  out(`then run\n  git pull && ${d.packageJson ? `${pm} install && ` : ""}${runDev}\n`);

  const daily: [string, string][] = [["mlj set NAME", `add or change a shared value in ${p.envFile}`]];
  if (p.localFile) daily.push([p.localFile, "your own overrides; mlj shows which ones it applied"]);
  daily.push(["mlj set NAME -f .env.staging", "another file: same key, or its own with --provider/--key"]);
  const width = Math.max(...daily.map(([c]) => c.length)) + 2;
  out(`\n${bold("Day to day")}\n`);
  for (const [command, what] of daily) out(`  ${command.padEnd(width)}${dim(what)}\n`);
  if (d.framework?.note) out(`\n${dim(`${d.framework.name}: ${d.framework.note}`)}\n`);
  out("\n");
}

// --- Choosing the key. These only run read-only commands: nothing is created until the plan is applied. ---

/** Asked for when the key already exists and the provider's CLI couldn't list it. */
const KEY_FORMATS = {
  aws: { question: "KMS key ARN", example: "arn:aws:kms:<region>:<account>:key/<id>", pattern: /^arn:aws[\w-]*:kms:[a-z0-9-]+:\d{12}:(key|alias)\/\S+$/ },
  gcp: {
    question: "Key resource name",
    example: "projects/<project>/locations/<location>/keyRings/<ring>/cryptoKeys/<key>",
    pattern: /^projects\/[^/]+\/locations\/[^/]+\/keyRings\/[^/]+\/cryptoKeys\/[^/]+$/,
  },
  azure: { question: "Key identifier", example: "https://<vault>.vault.azure.net/keys/<name>", pattern: /^https:\/\/[^/]+\/keys\/[\w-]+(\/[\w-]+)?\/?$/ },
};

const probe = (argv: string[]) => capture(argv, { what: argv[0]!, quiet: true });
const reason = (err: unknown) => (err as Error).message.split("\n").at(-1)!.trim().slice(0, 160);
const PERSONAL_VAULT = /^(private|personal|employee)$/i;

async function askKey(d: Detection, ask: Asker, project: string, out: Out): Promise<KeyChoice> {
  /** Providers whose CLI can list or create keys. */
  const guided = {
    aws: { label: "AWS KMS", cli: "aws", ask: askAwsKey },
    gcp: { label: "Google Cloud KMS", cli: "gcloud", ask: askGcpKey },
    azure: { label: "Azure Key Vault", cli: "az", ask: askAzureKey },
    "1password": { label: "1Password", cli: "op", ask: askOnePasswordKey },
  } as const;
  const entries = Object.entries(guided) as [keyof typeof guided, (typeof guided)[keyof typeof guided]][];
  const provider = await ask.select<keyof typeof guided | "command">(
    "Where should the encryption key live? Whoever can use it can decrypt the env.",
    [
      ...entries.map(([value, g]) => ({ value, label: g.label, hint: d.clis[g.cli] ? `${g.cli} CLI found` : undefined })),
      { value: "command", label: "Custom command", hint: "Vault, Doppler, Bitwarden, anything that prints a secret" },
    ],
    entries.find(([, g]) => d.clis[g.cli])?.[0] ?? "aws",
  );

  if (provider === "command") {
    const keyCommand = await ask.text("Command that prints the shared secret", {
      hint: "e.g. vault kv get -field=key secret/miljo, or doppler secrets get MILJO_KEY --plain",
      validate: (v) => (v ? undefined : "required"),
    });
    return { kms: { provider: "command", keyCommand } };
  }

  // With the provider's CLI we can list existing keys or create one. Otherwise, or if that's declined, ask for the key.
  const { cli } = guided[provider];
  const picked = d.clis[cli] ? await guided[provider].ask(ask, project, out) : undefined;
  if (picked) return picked;
  const hint = d.clis[cli] ? undefined : `No key yet? Install the ${cli} CLI and rerun \`mlj init\` to create one.`;

  if (provider === "1password") {
    const ref = await ask.text("1Password secret reference", {
      default: `op://Engineering/miljo ${project}/password`,
      hint: hint ?? "A password item in a vault the team shares. Everyone with access to it can decrypt.",
      validate: (v) => (ONE_PASSWORD_REF.test(v) ? undefined : "expected op://<vault>/<item>/<field>"),
    });
    return { kms: { provider: "1password", key: ref } };
  }
  const format = KEY_FORMATS[provider];
  const key = await ask.text(format.question, { hint, validate: (v) => (format.pattern.test(v) ? undefined : `expected ${format.example}`) });
  return { kms: { provider, key } };
}

async function askAwsKey(ask: Asker, project: string, out: Out): Promise<KeyChoice | undefined> {
  let aliases: { AliasArn: string; AliasName: string; TargetKeyId?: string }[];
  try {
    aliases = JSON.parse(await probe(["aws", "kms", "list-aliases", "--output", "json"])).Aliases ?? [];
  } catch (err) {
    out(`  ${dim(`couldn't use the aws CLI (${reason(err)}). Log in with \`aws sso login\` and rerun, or enter a key ARN.`)}\n`);
    return undefined;
  }
  aliases = aliases.filter((a) => a.TargetKeyId && !a.AliasName.startsWith("alias/aws/"));
  const base = `alias/miljo/${slug(project, /[^\w/-]/g)}`;
  let alias = base;
  for (let i = 2; aliases.some((a) => a.AliasName === alias); i++) alias = `${base}-${i}`;

  const choice = await ask.select(
    "Which KMS key?",
    [
      { value: "new", label: "Create a new key", hint: `${alias} · about $1/month` },
      ...aliases.slice(0, 15).map((a) => ({
        // Store the key ARN, not the alias: re-pointing an alias later must not break decryption.
        value: a.AliasArn.replace(/alias\/.+$/, `key/${a.TargetKeyId}`),
        label: a.AliasName.replace(/^alias\//, ""),
        hint: a.TargetKeyId,
      })),
      { value: "", label: "Enter an ARN" },
    ],
    "new",
  );
  if (choice !== "new") return choice ? { kms: { provider: "aws", key: choice } } : undefined;

  const region = await ask.text("AWS region for the key", {
    default:
      process.env.AWS_REGION || process.env.AWS_DEFAULT_REGION || (await probe(["aws", "configure", "get", "region"]).catch(() => "")) || "us-east-1",
    validate: (v) => (/^[a-z]{2}(-[a-z]+)+-\d+$/.test(v) ? undefined : "e.g. eu-west-1"),
  });
  return { newKey: { provider: "aws", region, alias, description: `miljo: shared env for ${project}` } };
}

async function askGcpKey(ask: Asker, project: string, out: Out): Promise<KeyChoice | undefined> {
  if (!(await probe(["gcloud", "config", "get-value", "account"]).catch(() => ""))) {
    out(`  ${dim("gcloud isn't logged in. Run `gcloud auth login` and rerun to create a key, or enter an existing one.")}\n`);
    return undefined;
  }
  const create = await ask.select("Which Cloud KMS key?", [
    { value: "new", label: "Create a new key", hint: "about $0.06/month" },
    { value: "", label: "Enter a key resource name" },
  ]);
  if (!create) return undefined;
  const current = await probe(["gcloud", "config", "get-value", "project"]).catch(() => "");
  const gcpProject = await ask.text("Google Cloud project for the key", {
    default: current === "(unset)" ? "" : current,
    validate: (v) => (/^[\w.:-]+$/.test(v) ? undefined : "a project id like acme-dev"),
  });
  const location = await ask.text("Location", {
    default: "global",
    hint: "global, or a region like europe-west1 if your data must stay there",
    validate: (v) => (/^[a-z0-9-]+$/.test(v) ? undefined : "e.g. global or europe-west1"),
  });
  return { newKey: { provider: "gcp", project: gcpProject, location, keyRing: "miljo", key: slug(project, /[^\w-]/g).slice(0, 63) } };
}

async function askAzureKey(ask: Asker, project: string, out: Out): Promise<KeyChoice | undefined> {
  let vaults: string[];
  try {
    vaults = JSON.parse(await probe(["az", "keyvault", "list", "--query", "[].name", "-o", "json"]));
  } catch (err) {
    out(`  ${dim(`couldn't use the az CLI (${reason(err)}). Run \`az login\` and rerun, or enter a key identifier.`)}\n`);
    return undefined;
  }
  if (!vaults.length) {
    out(`  ${dim("No Key Vault in this subscription. Create one first: az keyvault create --name <name> --resource-group <group>")}\n`);
    return undefined;
  }
  const name = slug(`miljo-${project}`, /[^0-9a-zA-Z-]/g);
  const vault = await ask.select("Create a key in which Key Vault?", [
    ...vaults.map((v) => ({ value: v, label: v, hint: `new RSA key "${name}"` })),
    { value: "", label: "Use an existing key", hint: "enter its identifier" },
  ]);
  return vault ? { newKey: { provider: "azure", vault, name } } : undefined;
}

async function askOnePasswordKey(ask: Asker, project: string, out: Out): Promise<KeyChoice | undefined> {
  let vaults: { name: string }[];
  try {
    vaults = JSON.parse(await probe(["op", "vault", "list", "--format", "json"]));
  } catch (err) {
    out(`  ${dim(`couldn't use the op CLI (${reason(err)}). Sign in with \`op signin\` and rerun, or enter a secret reference.`)}\n`);
    return undefined;
  }
  const title = `miljo ${project}`;
  const vault = await ask.select(
    "Create the shared secret in which 1Password vault? Everyone with access to it can decrypt.",
    [
      ...vaults.map((v) => ({ value: v.name, label: v.name, hint: PERSONAL_VAULT.test(v.name) ? "personal: teammates can't see it" : `new item "${title}"` })),
      { value: "", label: "Use an existing item", hint: "enter its op:// reference" },
    ],
    vaults.find((v) => !PERSONAL_VAULT.test(v.name))?.name ?? "",
  );
  return vault ? { newKey: { provider: "1password", vault, title } } : undefined;
}
