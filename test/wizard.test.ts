import { afterAll, describe, expect, test } from "bun:test";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { detect, scriptCandidates } from "../src/detect";
import { EnvFile } from "../src/envfile";
import { fakeClis } from "./fakes";
import type { Asker } from "../src/ui";
import { runWizard } from "../src/wizard";

// The wizard colors its output on a terminal; the assertions match plain text.
process.env.NO_COLOR = "1";

const BIN = resolve(import.meta.dir, "../src/bin.ts");
const dirs: string[] = [];
afterAll(() => dirs.forEach((d) => rmSync(d, { recursive: true, force: true })));

/** A Next.js app with a git repo, Next's default `.env*` ignore rule and secrets in .env.local. */
function nextApp(): string {
  const dir = mkdtempSync(join(tmpdir(), "miljo-wizard-"));
  dirs.push(dir);
  Bun.spawnSync(["git", "init", "-q"], { cwd: dir });
  writeFileSync(join(dir, ".gitignore"), "node_modules\n.env*\n");
  writeFileSync(join(dir, "pnpm-lock.yaml"), "");
  writeFileSync(
    join(dir, "package.json"),
    `${JSON.stringify(
      {
        name: "@acme/web",
        scripts: { dev: "next dev --turbo", build: "next build", lint: "next lint && tsc --noEmit", format: "prettier -w ." },
        dependencies: { next: "15.0.0", react: "19.0.0" },
      },
      null,
      2,
    )}\n`,
  );
  writeFileSync(join(dir, ".env.local"), "# db\nDATABASE_URL=postgres://localhost/acme\nSTRIPE_KEY=sk_test_1\nMY_FLAG=on\n");
  writeFileSync(join(dir, ".env.example"), "DATABASE_URL=\n");
  return dir;
}

/** Answers questions in order; each step names a fragment of the question it expects. "" takes the default. */
function scripted(steps: [string, string | boolean][]): Asker & { left: () => number } {
  const next = (question: string) => {
    const step = steps.shift();
    if (!step) throw new Error(`unexpected question: ${question}`);
    if (!question.includes(step[0])) throw new Error(`expected a question about "${step[0]}", got "${question}"`);
    return step[1];
  };
  return {
    left: () => steps.length,
    async text(question, opts = {}) {
      const value = (next(question) as string) || opts.default || "";
      const problem = opts.validate?.(value);
      if (problem) throw new Error(`invalid answer "${value}": ${problem}`);
      return value;
    },
    async confirm(question, def) {
      const answer = next(question);
      return answer === "" ? def : (answer as boolean);
    },
    async select(question, choices, def) {
      const answer = next(question) as string;
      const value = answer === "" ? (def ?? choices[0]!.value) : answer;
      if (!choices.some((c) => c.value === value)) throw new Error(`"${value}" is not a choice for "${question}"`);
      return value as any;
    },
    close() {},
  };
}

const happyPath = (): [string, string | boolean][] => [
  ["Project name", ""],
  ["Where should the encryption key live", "command"],
  ["Command that prints the shared secret", "printenv TEAM_SECRET"],
  ["Encrypted env file", ""],
  ["Import existing values into .env.dev", ""],
  ["Keep a personal", ""],
  ["Personal overrides file", ""],
  ["Which of these are personal", "MY_FLAG"],
  ['Run the "dev" script', ""],
  ['Run the "build" script', ""],
  ["Apply these changes", ""],
];

describe("detect", () => {
  test("recognises a Next.js + pnpm project and its env files", () => {
    const d = detect(nextApp());
    expect(d.framework?.name).toBe("Next.js");
    expect(d.packageManager).toBe("pnpm");
    expect(d.projectName).toBe("acme-web");
    expect(d.git).toBe(true);
    expect(d.envFiles).toEqual([
      { file: ".env.example", count: 1, encrypted: false, template: true },
      { file: ".env.local", count: 3, encrypted: false, template: false },
    ]);
  });

  test("script candidates skip chained commands and unrelated tools", () => {
    expect(scriptCandidates({ dev: "next dev", lint: "next lint && tsc", format: "prettier -w .", start: "mlj next start" })).toEqual([
      { name: "dev", command: "next dev", withMiljo: "mlj next dev", compound: false },
      { name: "lint", command: "next lint && tsc", withMiljo: "mlj next lint && tsc", compound: true },
    ]);
  });

  test("mlj goes after leading VAR=value assignments, like the shell would run it", () => {
    const [dev, serve, done] = scriptCandidates({
      dev: "PORT=3001 next dev",
      serve: `NODE_ENV=production LABEL="a b" node server.js`,
      done: "DEBUG=1 mlj next dev",
    });
    expect(dev?.withMiljo).toBe("PORT=3001 mlj next dev");
    expect(serve?.withMiljo).toBe(`NODE_ENV=production LABEL="a b" mlj node server.js`);
    expect(done).toBeUndefined();
  });
});

describe("setup wizard", () => {
  process.env.TEAM_SECRET = "team-secret";

  test("sets up a Next.js app: shared values encrypted, personal ones kept local", async () => {
    const dir = nextApp();
    const ask = scripted(happyPath());
    let out = "";
    await runWizard(dir, ask, (t) => (out += t));
    expect(ask.left()).toBe(0);
    expect(out).toContain("Next.js, pnpm, git repo");
    expect(out).toContain('skipping "lint"');
    expect(out).toContain("NEXT_PUBLIC_");
    expect(out).toContain("pnpm add -D mlj");

    // Only what can't live in the env file: the custom command and the overrides file.
    expect(JSON.parse(readFileSync(join(dir, "miljo.json"), "utf8"))).toEqual({
      kms: { provider: "command", keyCommand: "printenv TEAM_SECRET" },
      local: ".env.local",
    });

    const shared = EnvFile.parse(readFileSync(join(dir, ".env.dev"), "utf8"), ".env.dev");
    expect(shared.meta).toMatchObject({ project: "acme-web", name: "dev", kms: { provider: "command" } });
    expect([...shared.vars().keys()]).toEqual(["DATABASE_URL", "STRIPE_KEY"]);
    expect([...shared.vars().values()].every((v) => v.startsWith("encrypted:"))).toBe(true);

    const local = readFileSync(join(dir, ".env.local"), "utf8");
    expect(local).toContain("MY_FLAG=on");
    expect(local).not.toContain("DATABASE_URL");
    expect(local).toStartWith("# Personal overrides");

    expect(readFileSync(join(dir, ".gitignore"), "utf8")).toContain("!.env.dev");
    const pkg = JSON.parse(readFileSync(join(dir, "package.json"), "utf8"));
    expect(pkg.scripts).toMatchObject({ dev: "mlj next dev --turbo", build: "next build", lint: "next lint && tsc --noEmit" });

    // The encrypted file is committable and the result actually runs.
    expect(Bun.spawnSync(["git", "check-ignore", "-q", ".env.dev"], { cwd: dir }).exitCode).toBe(1);
    const run = Bun.spawnSync([process.execPath, BIN, "sh", "-c", 'printf "%s|%s|%s" "$DATABASE_URL" "$STRIPE_KEY" "$MY_FLAG"'], {
      cwd: dir,
      env: { PATH: process.env.PATH!, TEAM_SECRET: "team-secret" },
    });
    expect(run.stdout.toString()).toBe("postgres://localhost/acme|sk_test_1|on");
  });

  test("declining the plan changes nothing", async () => {
    const dir = nextApp();
    const steps = happyPath();
    steps[steps.length - 1] = ["Apply these changes", false];
    await runWizard(dir, scripted(steps), () => {});
    expect(existsSync(join(dir, "miljo.json"))).toBe(false);
    expect(existsSync(join(dir, ".env.dev"))).toBe(false);
    expect(readFileSync(join(dir, ".env.local"), "utf8")).toContain("DATABASE_URL");
  });

  test("if the key doesn't work, .env.local is left alone", async () => {
    const dir = nextApp();
    const steps = happyPath();
    steps[2] = ["Command that prints the shared secret", "printenv MISSING_SECRET"];
    await expect(runWizard(dir, scripted(steps), () => {})).rejects.toThrow("could not use the key");
    expect(existsSync(join(dir, ".env.dev"))).toBe(false);
    expect(readFileSync(join(dir, ".env.local"), "utf8")).toContain("DATABASE_URL=postgres://localhost/acme");
    expect(JSON.parse(readFileSync(join(dir, "package.json"), "utf8")).scripts.dev).toBe("next dev --turbo");
  });

  test("warns about env names the framework loads by itself", async () => {
    const dir = nextApp();
    const steps = happyPath();
    steps.splice(3, 1, ["Encrypted env file", ".env.development"], ["Use .env.development anyway", true]);
    steps[5] = ["Import existing values into .env.development", ""];
    let out = "";
    await runWizard(dir, scripted(steps), (t) => (out += t));
    expect(out).toContain("Next.js loads .env.development by itself");
    expect(JSON.parse(readFileSync(join(dir, "miljo.json"), "utf8")).file).toBe(".env.development");
  });

  describe("creating the key", () => {
    const realPath = process.env.PATH;
    const withClis = (scripts: Record<string, string>) => {
      const fake = fakeClis(scripts);
      dirs.push(fake.bin);
      process.env.PATH = `${fake.bin}:${realPath}`;
      return fake;
    };
    afterAll(() => {
      process.env.PATH = realPath;
    });

    test("1Password: creates a generated secret in a shared vault, only once the plan is approved", async () => {
      const fake = withClis({
        op: `case "$*" in
  "vault list --format json") echo '[{"id":"v1","name":"Private"},{"id":"v2","name":"Engineering"}]' ;;
  "item create "*) echo '{"id":"itm123","vault":{"id":"v2","name":"Engineering"}}' ;;
  "read op://Engineering/itm123/password") echo "generated-secret" ;;
  *) echo "unexpected: $*" >&2; exit 1 ;;
esac`,
      });
      const dir = nextApp();
      const steps = happyPath();
      // The shared vault is preselected over the personal one.
      steps.splice(1, 2, ["Where should the encryption key live", "1password"], ["Create the shared secret in which 1Password vault", ""]);
      let out = "";
      const ask = scripted(steps);
      const original = ask.confirm;
      ask.confirm = async (q, def) => {
        if (q.includes("Apply these changes")) expect(fake.calls().some((c) => c.startsWith("op item create"))).toBe(false);
        return original(q, def);
      };
      await runWizard(dir, ask, (t) => (out += t));
      expect(ask.left()).toBe(0);
      expect(out).toContain('1Password item "miljo acme-web" with a generated secret, in vault "Engineering"');
      expect(out).toContain('Your teammates need\n  access to the "Engineering" vault in 1Password');
      expect(fake.calls()).toContain(
        "op item create --category password --vault Engineering --title miljo acme-web --generate-password=letters,digits,40 --format json",
      );
      // The 1Password reference lives in the env file's header; miljo.json only has the overrides file.
      expect(JSON.parse(readFileSync(join(dir, "miljo.json"), "utf8"))).toEqual({ local: ".env.local" });
      expect(EnvFile.parse(readFileSync(join(dir, ".env.dev"), "utf8"), ".env.dev").meta!.kms).toEqual({
        provider: "1password",
        key: "op://Engineering/itm123/password",
      });
      expect(out).toContain("checked that the key can decrypt it again");
    });

    test("AWS: if creating the key fails, nothing is changed", async () => {
      delete process.env.AWS_REGION;
      delete process.env.AWS_DEFAULT_REGION;
      const fake = withClis({
        aws: `case "$*" in
  "kms list-aliases --output json") echo '{"Aliases":[{"AliasName":"alias/aws/s3","AliasArn":"arn:aws:kms:eu-west-1:111122223333:alias/aws/s3","TargetKeyId":"x"},{"AliasName":"alias/miljo/acme-web","AliasArn":"arn:aws:kms:eu-west-1:111122223333:alias/miljo/acme-web","TargetKeyId":"k1"}]}' ;;
  "configure get region") echo "eu-west-1" ;;
  "kms create-key "*) echo "An error occurred (AccessDeniedException) when calling the CreateKey operation: not authorized" >&2; exit 254 ;;
  *) echo "unexpected: $*" >&2; exit 1 ;;
esac`,
      });
      const dir = nextApp();
      const steps = happyPath();
      steps.splice(1, 2, ["Where should the encryption key live", "aws"], ["Which KMS key", "new"], ["AWS region for the key", ""]);
      let out = "";
      await expect(runWizard(dir, scripted(steps), (t) => (out += t))).rejects.toThrow("AccessDeniedException");
      // The alias is taken, so the new key gets the next free one; the region comes from the aws config.
      expect(out).toContain("AWS KMS key alias/miljo/acme-web-2 in eu-west-1 (about $1/month)");
      expect(out).toContain("$ aws kms create-key --region eu-west-1 --description 'miljo: shared env for acme-web'");
      expect(fake.calls().filter((c) => c.includes("create-alias"))).toEqual([]);
      expect(existsSync(join(dir, "miljo.json"))).toBe(false);
      expect(existsSync(join(dir, ".env.dev"))).toBe(false);
      expect(readFileSync(join(dir, ".env.local"), "utf8")).toContain("DATABASE_URL=postgres://localhost/acme");
    });

    test("AWS: an existing key can still be picked from the account", async () => {
      withClis({
        aws: `echo '{"Aliases":[{"AliasName":"alias/team","AliasArn":"arn:aws:kms:eu-west-1:111122223333:alias/team","TargetKeyId":"k1"}]}'`,
      });
      const dir = nextApp();
      const steps = happyPath();
      steps.splice(1, 2, ["Where should the encryption key live", "aws"], ["Which KMS key", "arn:aws:kms:eu-west-1:111122223333:key/k1"]);
      steps[steps.length - 1] = ["Apply these changes", false];
      let out = "";
      await runWizard(dir, scripted(steps), (t) => (out += t));
      expect(out).toContain("with aws arn:aws:kms:eu-west-1:111122223333:key/k1");
      expect(out).not.toContain("new key");
    });
  });
});
