import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { randomBytes } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { deriveKey, newDataKey, seal } from "../src/crypto";
import { EnvFile } from "../src/envfile";
import { signV4 } from "../src/providers/sigv4";
import { wrapAad } from "../src/providers/types";
import { fakeClis } from "./fakes";

const BIN = resolve(import.meta.dir, "../src/bin.ts");
const dirs: string[] = [];

function project(config: object): string {
  const dir = mkdtempSync(join(tmpdir(), "miljo-test-"));
  dirs.push(dir);
  writeFileSync(join(dir, "miljo.json"), JSON.stringify(config));
  return dir;
}

async function mlj(cwd: string, args: string[], opts: { stdin?: string; env?: Record<string, string> } = {}) {
  const proc = Bun.spawn([process.execPath, BIN, ...args], {
    cwd,
    env: { PATH: process.env.PATH!, HOME: process.env.HOME ?? "/tmp", NO_COLOR: "1", ...opts.env },
    stdin: opts.stdin === undefined ? "ignore" : new Blob([opts.stdin]),
    stdout: "pipe",
    stderr: "pipe",
  });
  const [stdout, stderr, code] = await Promise.all([
    new Response(proc.stdout).text(),
    new Response(proc.stderr).text(),
    proc.exited,
  ]);
  return { stdout, stderr, code };
}

const envFile = (dir: string, env = "dev") => join(dir, `.env.${env}`);
const readEnv = (dir: string, env = "dev") => {
  const file = EnvFile.parse(readFileSync(envFile(dir, env), "utf8"), "test");
  return { meta: file.meta!, vars: Object.fromEntries(file.vars()) };
};

// --- Fake KMS endpoints. "Wrapping" is reversible JSON, but each fake checks
// auth and that the same context/AAD is supplied on unwrap, like the real thing.
let server: ReturnType<typeof Bun.serve>;
const calls: string[] = [];
const AWS_CREDS = { accessKeyId: "AKIDTEST", secretAccessKey: "secret", sessionToken: "session" };
const encode = (o: object) => Buffer.from(JSON.stringify(o)).toString("base64");
const decode = (s: string) => JSON.parse(Buffer.from(s, "base64").toString());
const deny = (status: number, body: object) => Response.json(body, { status });

beforeAll(() => {
  server = Bun.serve({
    port: 0,
    async fetch(req) {
      const url = new URL(req.url);
      const body = req.method === "POST" ? await req.text() : "";
      calls.push(`${req.method} ${url.pathname}`);

      if (url.pathname === "/aws/") {
        const target = req.headers.get("x-amz-target")!;
        // Re-sign what we received; any difference in signed parts breaks the signature.
        const expected = signV4({
          method: "POST",
          url,
          headers: { "content-type": req.headers.get("content-type")!, "x-amz-target": target },
          body,
          service: "kms",
          region: "eu-west-1",
          credentials: AWS_CREDS,
          now: new Date(req.headers.get("x-amz-date")!.replace(/(\d{4})(\d\d)(\d\d)T(\d\d)(\d\d)(\d\d)Z/, "$1-$2-$3T$4:$5:$6Z")),
        });
        if (req.headers.get("authorization") !== expected.authorization) {
          return deny(400, { __type: "InvalidSignatureException", message: "bad signature" });
        }
        const input = JSON.parse(body);
        if (target === "TrentService.Encrypt") {
          return Response.json({ CiphertextBlob: encode({ k: input.Plaintext, c: input.EncryptionContext }), KeyId: input.KeyId });
        }
        const blob = decode(input.CiphertextBlob);
        if (JSON.stringify(blob.c) !== JSON.stringify(input.EncryptionContext)) {
          return deny(400, { __type: "InvalidCiphertextException", message: "context mismatch" });
        }
        return Response.json({ Plaintext: blob.k });
      }

      if (url.pathname.startsWith("/gcp/v1/")) {
        if (req.headers.get("authorization") !== "Bearer gcp-token") return deny(401, { error: { message: "unauthenticated" } });
        const input = JSON.parse(body);
        if (url.pathname.endsWith(":encrypt")) return Response.json({ ciphertext: encode({ k: input.plaintext, a: input.additionalAuthenticatedData }) });
        const blob = decode(input.ciphertext);
        if (blob.a !== input.additionalAuthenticatedData) return deny(400, { error: { message: "aad mismatch" } });
        return Response.json({ plaintext: blob.k });
      }

      if (url.pathname.startsWith("/keys/")) {
        if (req.headers.get("authorization") !== "Bearer az-token") return deny(401, { error: { message: "unauthorized" } });
        if (url.searchParams.get("api-version") !== "7.4") return deny(400, { error: { message: "api-version" } });
        const kid = `${url.origin}/keys/dev-key/v2`;
        if (req.method === "GET" && url.pathname === "/keys/dev-key") return Response.json({ key: { kid } });
        const input = JSON.parse(body);
        if (input.alg !== "RSA-OAEP-256") return deny(400, { error: { message: "alg" } });
        if (url.pathname === "/keys/dev-key/v2/wrapkey") return Response.json({ kid, value: Buffer.from(`wrapped:${input.value}`).toString("base64url") });
        if (url.pathname === "/keys/dev-key/v2/unwrapkey") {
          return Response.json({ kid, value: Buffer.from(input.value, "base64url").toString().replace(/^wrapped:/, "") });
        }
      }
      return new Response("not found", { status: 404 });
    },
  });
});

afterAll(() => {
  server.stop(true);
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true });
});

const PRINT = ["sh", "-c", 'printf "%s|%s" "$DATABASE_URL" "$API_KEY"'];

describe("custom command provider", () => {
  const env = { TEAM_SECRET: "hunter2" };
  const config = { project: "demo", kms: { provider: "command", keyCommand: "printenv TEAM_SECRET" } };

  test("set, run, get, ls, rm", async () => {
    const dir = project(config);
    expect((await mlj(dir, ["set", "DATABASE_URL"], { stdin: "postgres://localhost\n", env })).code).toBe(0);
    expect((await mlj(dir, ["set", "API_KEY=abc"], { env })).code).toBe(0);

    const run = await mlj(dir, PRINT, { env });
    expect(run).toMatchObject({ code: 0, stdout: "postgres://localhost|abc" });
    expect(run.stderr).toContain("injected 2 variables");

    expect((await mlj(dir, ["get", "API_KEY"], { env })).stdout).toBe("abc\n");
    // Names are readable without any key; values are not.
    expect((await mlj(dir, ["ls"])).stdout).toBe("DATABASE_URL\nAPI_KEY\n");
    const raw = readFileSync(envFile(dir), "utf8");
    expect(raw).not.toContain("postgres://localhost");
    expect(raw).not.toContain("hunter2");

    expect((await mlj(dir, ["rm", "API_KEY"])).code).toBe(0);
    expect((await mlj(dir, ["ls"])).stdout).toBe("DATABASE_URL\n");
  });

  test("passes through the exit code and keeps shell values unless --override", async () => {
    const dir = project(config);
    await mlj(dir, ["set", "API_KEY=file"], { env });
    expect((await mlj(dir, ["sh", "-c", "exit 42"], { env })).code).toBe(42);
    expect((await mlj(dir, ["printenv", "API_KEY"], { env: { ...env, API_KEY: "shell" } })).stdout).toBe("shell\n");
    expect((await mlj(dir, ["--override", "printenv", "API_KEY"], { env: { ...env, API_KEY: "shell" } })).stdout).toBe("file\n");
  });

  test("refuses to launch when the key is wrong or the file was tampered with", async () => {
    const dir = project(config);
    await mlj(dir, ["set", "DATABASE_URL=a", "API_KEY=b"], { env });

    const wrongKey = await mlj(dir, ["sh", "-c", "echo LAUNCHED"], { env: { TEAM_SECRET: "nope" } });
    expect(wrongKey.code).toBe(1);
    expect(wrongKey.stdout).toBe("");

    // Moving a ciphertext to another name must fail (values are bound to their name).
    const { vars } = readEnv(dir);
    const text = readFileSync(envFile(dir), "utf8");
    writeFileSync(envFile(dir), text.replace(`API_KEY=${vars.API_KEY}`, `API_KEY=${vars.DATABASE_URL}`));
    const swapped = await mlj(dir, ["sh", "-c", "echo LAUNCHED"], { env });
    expect(swapped.code).toBe(1);
    expect(swapped.stdout).toBe("");
    expect(swapped.stderr).toContain("could not decrypt API_KEY");
  });

  test("a file copied from another environment is rejected", async () => {
    const dir = project({ ...config, environments: { prod: {} } });
    await mlj(dir, ["set", "API_KEY=dev-value"], { env });
    writeFileSync(envFile(dir, "prod"), readFileSync(envFile(dir)));
    const res = await mlj(dir, ["-e", "prod", "printenv", "API_KEY"], { env });
    expect(res.code).toBe(1);
    expect(res.stderr).toContain("belongs to demo/dev");
  });

  test("import and rotate", async () => {
    const dir = project(config);
    writeFileSync(join(dir, ".env.local"), 'DATABASE_URL="postgres://x"\nexport API_KEY=k # note\n');
    expect((await mlj(dir, ["import", ".env.local"], { env })).code).toBe(0);
    const before = readEnv(dir);
    expect((await mlj(dir, ["rotate"], { env })).code).toBe(0);
    const after = readEnv(dir);
    expect(after.meta.wrappedKey).not.toBe(before.meta.wrappedKey);
    expect(after.vars.API_KEY).not.toBe(before.vars.API_KEY);
    expect((await mlj(dir, PRINT, { env })).stdout).toBe("postgres://x|k");
    expect(JSON.parse((await mlj(dir, ["export", "--format", "json"], { env })).stdout)).toEqual({ API_KEY: "k", DATABASE_URL: "postgres://x" });
  });

  test("wrap/unwrap commands", async () => {
    // A toy "KMS" that just prefixes the key, to exercise the stdin/stdout contract.
    const dir = project({
      project: "demo",
      kms: { provider: "command", wrapCommand: "printf 'toy:'; cat", unwrapCommand: "sed 's/^toy://'" },
    });
    await mlj(dir, ["set", "API_KEY=wrapped-ok"]);
    expect(readEnv(dir).meta.wrappedKey).toStartWith("toy:");
    expect((await mlj(dir, ["printenv", "API_KEY"])).stdout).toBe("wrapped-ok\n");
  });

  test("forwards SIGTERM to the child", async () => {
    const dir = project(config);
    await mlj(dir, ["set", "API_KEY=x"], { env });
    const proc = Bun.spawn(
      [process.execPath, BIN, "-q", "sh", "-c", 'trap "echo got-term; exit 3" TERM; echo ready; while true; do sleep 0.05; done'],
      { cwd: dir, env: { PATH: process.env.PATH!, ...env }, stdin: "ignore", stdout: "pipe", stderr: "inherit" },
    );
    const reader = proc.stdout.getReader();
    let out = "";
    while (!out.includes("ready")) out += new TextDecoder().decode((await reader.read()).value);
    proc.kill("SIGTERM");
    for (let chunk = await reader.read(); !chunk.done; chunk = await reader.read()) out += new TextDecoder().decode(chunk.value);
    expect(out).toContain("got-term");
    expect(await proc.exited).toBe(3);
  });
});

describe("cloud providers (fake endpoints)", () => {
  test("aws", async () => {
    const dir = project({
      project: "demo",
      kms: { provider: "aws", key: "arn:aws:kms:eu-west-1:111122223333:key/abc", endpoint: `${server.url}aws/` },
    });
    const env = { AWS_ACCESS_KEY_ID: AWS_CREDS.accessKeyId, AWS_SECRET_ACCESS_KEY: AWS_CREDS.secretAccessKey, AWS_SESSION_TOKEN: AWS_CREDS.sessionToken };
    const set = await mlj(dir, ["set", "API_KEY=from-aws"], { env });
    expect(set.stderr).not.toContain("miljo:");
    expect(set.code).toBe(0);
    expect(decode(readEnv(dir).meta.wrappedKey).c).toEqual({ "miljo-project": "demo", "miljo-environment": "dev" });
    expect((await mlj(dir, ["printenv", "API_KEY"], { env })).stdout).toBe("from-aws\n");

    const badCreds = await mlj(dir, ["printenv", "API_KEY"], { env: { ...env, AWS_SECRET_ACCESS_KEY: "wrong" } });
    expect(badCreds.code).toBe(1);
    expect(badCreds.stderr).toContain("InvalidSignatureException");
  });

  test("gcp", async () => {
    const dir = project({
      project: "demo",
      kms: { provider: "gcp", key: "projects/p/locations/global/keyRings/r/cryptoKeys/dev", endpoint: `${server.url}gcp` },
    });
    const env = { GOOGLE_OAUTH_ACCESS_TOKEN: "gcp-token" };
    expect((await mlj(dir, ["set", "API_KEY=from-gcp"], { env })).code).toBe(0);
    expect(calls).toContain("POST /gcp/v1/projects/p/locations/global/keyRings/r/cryptoKeys/dev:encrypt");
    expect((await mlj(dir, ["printenv", "API_KEY"], { env })).stdout).toBe("from-gcp\n");
    expect((await mlj(dir, ["printenv", "API_KEY"], { env: { GOOGLE_OAUTH_ACCESS_TOKEN: "nope" } })).code).toBe(1);
  });

  test("azure stores the versioned key id and only unwraps with the configured key", async () => {
    const dir = project({
      project: "demo",
      kms: { provider: "azure", key: `${server.url}keys/dev-key`, tokenCommand: "echo az-token" },
    });
    expect((await mlj(dir, ["set", "API_KEY=from-azure"])).code).toBe(0);
    const { meta } = readEnv(dir);
    expect(meta.keyVersion).toBe(`${server.url}keys/dev-key/v2`);
    expect((await mlj(dir, ["printenv", "API_KEY"])).stdout).toBe("from-azure\n");

    // A tampered keyVersion must not redirect the bearer token elsewhere.
    const text = readFileSync(envFile(dir), "utf8");
    writeFileSync(envFile(dir), text.replace(meta.keyVersion!, "https://evil.example/keys/dev-key/v2"));
    const res = await mlj(dir, ["printenv", "API_KEY"]);
    expect(res.code).toBe(1);
    expect(res.stderr).toContain("does not match the configured key");
  });

  test("rotate migrates from one provider to another", async () => {
    const awsEnv = {
      AWS_ACCESS_KEY_ID: AWS_CREDS.accessKeyId,
      AWS_SECRET_ACCESS_KEY: AWS_CREDS.secretAccessKey,
      AWS_SESSION_TOKEN: AWS_CREDS.sessionToken,
      AWS_ENDPOINT_URL_KMS: `${server.url}aws/`,
    };
    const env = { ...awsEnv, TEAM_SECRET: "s" };
    const dir = project({ project: "demo", kms: { provider: "aws", key: "arn:aws:kms:eu-west-1:111122223333:key/abc" } });
    await mlj(dir, ["set", "API_KEY=migrated"], { env });

    // miljo.json switches to another key: the file is still unlocked with the key it records, with a warning.
    writeFileSync(join(dir, "miljo.json"), JSON.stringify({ project: "demo", kms: { provider: "command", keyCommand: "printenv TEAM_SECRET" } }));
    const warned = await mlj(dir, ["printenv", "API_KEY"], { env });
    expect(warned.stdout).toBe("migrated\n");
    expect(warned.stderr).toContain("run `mlj rotate -e dev`");

    expect((await mlj(dir, ["rotate"], { env })).code).toBe(0);
    expect(readEnv(dir).meta.kms).toEqual({ provider: "command" });
    // No AWS access needed any more.
    const after = await mlj(dir, ["printenv", "API_KEY"], { env: { TEAM_SECRET: "s" } });
    expect(after).toMatchObject({ code: 0, stdout: "migrated\n" });
    expect(after.stderr).not.toContain("warning");
  });
});

describe("environments", () => {
  // Two keys: everyone has the dev secret, only some people have the staging one.
  const config = {
    project: "demo",
    kms: { provider: "command", keyCommand: "printenv DEV_SECRET" },
    environments: {
      staging: { kms: { provider: "command", keyCommand: "printenv STAGING_SECRET" } },
      local: {},
    },
  };
  const everyone = { DEV_SECRET: "d" };
  const maintainer = { DEV_SECRET: "d", STAGING_SECRET: "s" };

  test("encrypt a plaintext .env file in place, keeping comments and order", async () => {
    const dir = project(config);
    writeFileSync(envFile(dir, "staging"), "# Database\nDATABASE_URL=postgres://staging\n\n# Config\nexport API_KEY='k 1'\n");
    expect((await mlj(dir, ["-e", "staging", "ls"])).stdout).toContain("(plaintext)");

    const res = await mlj(dir, ["encrypt", "-e", "staging"], { env: maintainer });
    expect(res.stderr).toContain("encrypted 2 values in .env.staging");
    const text = readFileSync(envFile(dir, "staging"), "utf8");
    expect(text).not.toContain("postgres://staging");
    expect(text.split("\n").slice(2)).toEqual([
      "# Database",
      expect.stringMatching(/^DATABASE_URL=encrypted:/),
      "",
      "# Config",
      expect.stringMatching(/^API_KEY=encrypted:/),
      "",
    ]);
    expect((await mlj(dir, ["-e", "staging", ...PRINT], { env: maintainer })).stdout).toBe("postgres://staging|k 1");

    // A plaintext line added by hand later is injected as-is, and `mlj encrypt` picks it up.
    writeFileSync(envFile(dir, "staging"), `${text}PORT=3000\n`);
    expect((await mlj(dir, ["-e", "staging", "printenv", "PORT"], { env: maintainer })).stdout).toBe("3000\n");
    expect((await mlj(dir, ["encrypt", "-e", "staging"], { env: maintainer })).stderr).toContain("encrypted 1 value");
    expect(readEnv(dir, "staging").vars.PORT).toStartWith("encrypted:");
  });

  test("set --plain keeps non-secrets readable", async () => {
    const dir = project(config);
    await mlj(dir, ["set", "--plain", "PORT=3000", "GREETING=hello world"]);
    expect(readFileSync(envFile(dir), "utf8")).toBe('PORT=3000\nGREETING="hello world"\n');
    // No encrypted values, so no key is needed to run.
    expect((await mlj(dir, ["printenv", "GREETING"])).stdout).toBe("hello world\n");
  });

  test("each environment can have its own key", async () => {
    const dir = project(config);
    await mlj(dir, ["set", "API_KEY=dev"], { env: maintainer });
    await mlj(dir, ["set", "-e", "staging", "API_KEY=staging"], { env: maintainer });

    expect((await mlj(dir, ["printenv", "API_KEY"], { env: everyone })).stdout).toBe("dev\n");
    expect((await mlj(dir, ["-f", ".env.staging", "printenv", "API_KEY"], { env: maintainer })).stdout).toBe("staging\n");
    expect((await mlj(dir, ["printenv", "API_KEY"], { env: { ...maintainer, MILJO_ENV: "staging" } })).stdout).toBe("staging\n");
    const denied = await mlj(dir, ["-e", "staging", "sh", "-c", "echo LAUNCHED"], { env: everyone });
    expect(denied.code).toBe(1);
    expect(denied.stdout).toBe("");

    const table = (await mlj(dir, ["envs", "--check"], { env: everyone })).stdout;
    expect(table).toMatch(/\*\s+dev\s+\.env\.dev\s+command `printenv DEV_SECRET` \(same key as local\)\s+1\s+yes/);
    expect(table).toMatch(/staging\s+\.env\.staging\s+command `printenv STAGING_SECRET`\s+1\s+no: /);
    expect(table).toMatch(/local\s+\.env\.local\s+.*not created/);
  });

  test("unknown environments are refused instead of falling back to the default key", async () => {
    const dir = project(config);
    const res = await mlj(dir, ["set", "-e", "prod", "API_KEY=x"], { env: maintainer });
    expect(res.code).toBe(1);
    expect(res.stderr).toContain('unknown environment "prod"');
    expect(res.stderr).toContain("mlj envs add prod");

    const unknownFile = await mlj(dir, ["-f", ".env.prod", "true"]);
    expect(unknownFile.stderr).toContain(".env.prod is not an environment");
  });

  test("envs add writes miljo.json", async () => {
    const dir = project(config);
    expect((await mlj(dir, ["envs", "add", "prod", "--provider", "command", "--key", "printenv PROD_SECRET"])).code).toBe(0);
    const shared = await mlj(dir, ["envs", "add", "preview", "-f", "env/preview.env"]);
    expect(shared.stderr).toContain("shares the default key");
    const written = JSON.parse(readFileSync(join(dir, "miljo.json"), "utf8"));
    expect(written.environments.prod).toEqual({ kms: { provider: "command", keyCommand: "printenv PROD_SECRET" } });
    expect(written.environments.preview).toEqual({ file: "env/preview.env" });

    await mlj(dir, ["set", "-e", "preview", "A=1"], { env: everyone });
    expect((await mlj(dir, ["-f", "env/preview.env", "printenv", "A"], { env: everyone })).stdout).toBe("1\n");
  });

  test("local overrides are opt-in, per environment, and below the shell", async () => {
    const dir = project({ ...config, environments: { ...config.environments, dev: { localOverrides: ".env.local" } } });
    await mlj(dir, ["set", "DATABASE_URL=shared-db", "API_KEY=shared-key"], { env: maintainer });
    await mlj(dir, ["set", "-e", "staging", "DATABASE_URL=staging-db"], { env: maintainer });
    writeFileSync(join(dir, ".env.local"), "DATABASE_URL=my-db\nMY_FLAG=on\n");

    const res = await mlj(dir, ["sh", "-c", 'printf "%s|%s|%s" "$DATABASE_URL" "$API_KEY" "$MY_FLAG"'], { env: everyone });
    expect(res.stdout).toBe("my-db|shared-key|on");
    expect(res.stderr).toContain(".env.local: DATABASE_URL, MY_FLAG");

    // Exports in the shell still win over both files.
    expect((await mlj(dir, ["printenv", "DATABASE_URL"], { env: { ...everyone, DATABASE_URL: "shell-db" } })).stdout).toBe("shell-db\n");
    // Not configured for staging, so staging is untouched by .env.local.
    expect((await mlj(dir, ["-e", "staging", "printenv", "DATABASE_URL"], { env: maintainer })).stdout).toBe("staging-db\n");
    // `get` shows the shared value; `export` shows what the app gets.
    expect((await mlj(dir, ["get", "DATABASE_URL"], { env: everyone })).stdout).toBe("shared-db\n");
    expect((await mlj(dir, ["export"], { env: everyone })).stdout).toContain("DATABASE_URL=my-db");

    // A missing overrides file is fine (most teammates won't have one).
    rmSync(join(dir, ".env.local"));
    expect((await mlj(dir, ["printenv", "DATABASE_URL"], { env: everyone })).stdout).toBe("shared-db\n");
  });

  test("without localOverrides, .env.local is left to the framework", async () => {
    const dir = project(config);
    await mlj(dir, ["set", "DATABASE_URL=shared-db"], { env: everyone });
    writeFileSync(join(dir, ".env.local"), "DATABASE_URL=my-db\n");
    expect((await mlj(dir, ["printenv", "DATABASE_URL"], { env: everyone })).stdout).toBe("shared-db\n");
  });

  test("warns when the overrides file could be committed", async () => {
    const dir = project({ ...config, environments: { dev: { localOverrides: ".env.local" } } });
    Bun.spawnSync(["git", "init", "-q"], { cwd: dir });
    await mlj(dir, ["set", "A=1"], { env: everyone });
    writeFileSync(join(dir, ".env.local"), "A=2\n");
    const res = await mlj(dir, ["printenv", "A"], { env: everyone });
    expect(res.stdout).toBe("2\n");
    expect(res.stderr).toContain(".env.local holds personal plaintext overrides but is not git-ignored");
  });

  test("warns when a newly encrypted file is git-ignored", async () => {
    const dir = project(config);
    Bun.spawnSync(["git", "init", "-q"], { cwd: dir });
    writeFileSync(join(dir, ".gitignore"), ".env*\n");
    const res = await mlj(dir, ["set", "API_KEY=x"], { env: everyone });
    expect(res.stderr).toContain("ignored by git");
    expect(res.stderr).toContain("!.env.dev");
  });
});

describe("tampered, merged and older env files", () => {
  const awsEnv = { AWS_ACCESS_KEY_ID: AWS_CREDS.accessKeyId, AWS_SECRET_ACCESS_KEY: AWS_CREDS.secretAccessKey, AWS_SESSION_TOKEN: AWS_CREDS.sessionToken };
  const awsProject = (key = "arn:aws:kms:eu-west-1:111122223333:key/abc") =>
    project({ project: "demo", kms: { provider: "aws", key, endpoint: `${server.url}aws/` } });
  const editHeader = (dir: string, edit: (meta: any) => void) => {
    const text = readFileSync(envFile(dir), "utf8");
    const line = text.split("\n").find((l) => l.startsWith("#miljo {"))!;
    const meta = JSON.parse(line.slice("#miljo ".length));
    edit(meta);
    writeFileSync(envFile(dir), text.replace(line, `#miljo ${JSON.stringify(meta)}`));
  };

  test("commands and endpoints in the header are refused, never run", async () => {
    const dir = awsProject();
    await mlj(dir, ["set", "API_KEY=secret"], { env: awsEnv });
    const marker = join(dir, "PWNED");
    editHeader(dir, (meta) => (meta.kms.credentialsCommand = `touch '${marker}'; echo '{}'`));

    for (const args of [["printenv", "API_KEY"], ["envs", "--check"], ["get", "API_KEY"], ["set", "B=1"]]) {
      const res = await mlj(dir, args, { env: awsEnv });
      expect(res.stderr + res.stdout).toContain('unexpected field "kms.credentialsCommand"');
      expect(res.stdout).not.toContain("secret");
    }
    expect(existsSync(marker)).toBe(false);

    editHeader(dir, (meta) => {
      delete meta.kms.credentialsCommand;
      meta.kms.endpoint = "https://evil.example/";
    });
    expect((await mlj(dir, ["printenv", "API_KEY"], { env: awsEnv })).stderr).toContain('unexpected field "kms.endpoint"');
  });

  test("a file sealed with a previous key is unlocked with miljo.json's credentials and endpoint", async () => {
    const dir = awsProject();
    await mlj(dir, ["set", "API_KEY=before-switch"], { env: awsEnv });
    // miljo.json moves to a new key; the file still names the old one. Only the endpoint in miljo.json reaches the fake KMS.
    writeFileSync(join(dir, "miljo.json"), JSON.stringify({ project: "demo", kms: { provider: "aws", key: "arn:aws:kms:eu-west-1:111122223333:key/new", endpoint: `${server.url}aws/` } }));
    const res = await mlj(dir, ["printenv", "API_KEY"], { env: awsEnv });
    expect(res.stdout).toBe("before-switch\n");
    expect(res.stderr).toContain("is encrypted with aws arn:aws:kms:eu-west-1:111122223333:key/abc but miljo.json says aws arn:aws:kms:eu-west-1:111122223333:key/new");
  });

  test("writing to a file whose header is missing is refused instead of starting a new key", async () => {
    const env = { TEAM_SECRET: "a-long-enough-team-secret" };
    const dir = project({ project: "demo", kms: { provider: "command", keyCommand: "printenv TEAM_SECRET" } });
    await mlj(dir, ["set", "A=1"], { env });
    const headerless = readFileSync(envFile(dir), "utf8").split("\n").filter((l) => !l.startsWith("#miljo")).join("\n");
    writeFileSync(envFile(dir), headerless);
    for (const args of [["set", "B=2"], ["encrypt"], ["rotate"]]) {
      const res = await mlj(dir, args, { env });
      expect(res.code).toBe(1);
      expect(res.stderr).toContain("has encrypted values but no #miljo header");
    }
    expect(readFileSync(envFile(dir), "utf8")).toBe(headerless);
  });

  test("values left under an old data key by a merge are named", async () => {
    const env = { TEAM_SECRET: "a-long-enough-team-secret" };
    const dir = project({ project: "demo", kms: { provider: "command", keyCommand: "printenv TEAM_SECRET" } });
    await mlj(dir, ["set", "A=1", "PORT=3000"], { env });
    await mlj(dir, ["set", "--plain", "PORT=3000"]);
    const base = readFileSync(envFile(dir), "utf8");

    // Branch 1 adds B after the plaintext PORT line; branch 2 rotates. Git merges these without a conflict.
    await mlj(dir, ["set", "B=2"], { env });
    const bLine = readFileSync(envFile(dir), "utf8").split("\n").find((l) => l.startsWith("B="))!;
    writeFileSync(envFile(dir), base);
    await mlj(dir, ["rotate"], { env });
    writeFileSync(envFile(dir), `${readFileSync(envFile(dir), "utf8")}${bLine}\n`);

    const res = await mlj(dir, ["sh", "-c", "echo LAUNCHED"], { env });
    expect(res.code).toBe(1);
    expect(res.stdout).toBe("");
    expect(res.stderr).toMatch(/B in \.env\.dev was encrypted with data key [0-9a-f]{8}, but the file's header now holds data key [0-9a-f]{8}/);
    expect(res.stderr).toContain("mlj rotate");

    await mlj(dir, ["set", "B=2"], { env });
    expect((await mlj(dir, ["sh", "-c", 'printf "%s|%s|%s" "$A" "$B" "$PORT"'], { env })).stdout).toBe("1|2|3000");
  });

  test("files from before key ids and scrypt still work, and rotate upgrades them", async () => {
    const secret = "short-secret";
    const env = { TEAM_SECRET: secret };
    const dir = project({ project: "demo", kms: { provider: "command", keyCommand: "printenv TEAM_SECRET" } });
    const ctx = { project: "demo", environment: "dev" };
    const dataKey = newDataKey();
    const salt = randomBytes(16);
    const kek = deriveKey(secret, salt, "miljo/v1/kek/demo/dev");
    const wrappedKey = `k1.${Buffer.concat([salt, seal(kek, dataKey, wrapAad(ctx))]).toString("base64")}`;
    const value = seal(dataKey, "legacy", JSON.stringify(["miljo/v1/value", "demo", "dev", "API_KEY"])).toString("base64");
    writeFileSync(
      envFile(dir),
      `#miljo ${JSON.stringify({ v: 1, project: "demo", environment: "dev", kms: { provider: "command" }, wrappedKey })}\nAPI_KEY=encrypted:${value}\n`,
    );

    expect((await mlj(dir, ["printenv", "API_KEY"], { env })).stdout).toBe("legacy\n");
    await mlj(dir, ["set", "B=new"], { env });
    expect(readEnv(dir).meta.keyId).toMatch(/^[0-9a-f]{8}$/);
    expect(readEnv(dir).vars.B).toStartWith(`encrypted:${readEnv(dir).meta.keyId}:`);

    const rotated = await mlj(dir, ["rotate"], { env });
    expect(rotated.stderr).toContain("brute-forced offline");
    expect(readEnv(dir).meta.wrappedKey).toStartWith("k2.");
    expect((await mlj(dir, ["sh", "-c", 'printf "%s|%s" "$API_KEY" "$B"'], { env })).stdout).toBe("legacy|new");
  });
});

describe("envs add --new-key", () => {
  test("gcp: creates a key in the same key ring and uses it for that environment only", async () => {
    const fake = fakeClis({
      gcloud: `case "$*" in
  "kms keyrings create "*) echo "ERROR: ALREADY_EXISTS: KeyRing r already exists" >&2; exit 1 ;;
  "kms keys create "*) ;;
  *) exit 1 ;;
esac`,
    });
    dirs.push(fake.bin);
    const endpoint = `${server.url}gcp`;
    const dir = project({ project: "demo", kms: { provider: "gcp", key: "projects/p/locations/global/keyRings/r/cryptoKeys/dev", endpoint } });
    const env = { PATH: `${fake.bin}:${process.env.PATH}`, GOOGLE_OAUTH_ACCESS_TOKEN: "gcp-token" };

    const add = await mlj(dir, ["envs", "add", "prod", "--new-key"], { env });
    expect(add.code).toBe(0);
    expect(add.stderr).toContain("roles/cloudkms.cryptoKeyEncrypterDecrypter");
    // The key ring already exists, which is fine.
    expect(fake.calls()).toEqual([
      "gcloud kms keyrings create r --location global --project p --quiet",
      "gcloud kms keys create demo-prod --keyring r --location global --project p --purpose encryption --quiet",
    ]);
    const config = JSON.parse(readFileSync(join(dir, "miljo.json"), "utf8"));
    expect(config.environments.prod.kms).toEqual({ provider: "gcp", key: "projects/p/locations/global/keyRings/r/cryptoKeys/demo-prod", endpoint });

    expect((await mlj(dir, ["set", "API_KEY=prod-secret", "-e", "prod"], { env })).code).toBe(0);
    expect(calls).toContain("POST /gcp/v1/projects/p/locations/global/keyRings/r/cryptoKeys/demo-prod:encrypt");
    expect((await mlj(dir, ["-e", "prod", "printenv", "API_KEY"], { env })).stdout).toBe("prod-secret\n");
  });

  test("aws: a failed alias doesn't stop the key from being used", async () => {
    const fake = fakeClis({
      aws: `case "$*" in
  "kms create-key "*) echo "arn:aws:kms:eu-west-1:111122223333:key/new-1" ;;
  *) echo "An error occurred (AlreadyExistsException)" >&2; exit 254 ;;
esac`,
    });
    dirs.push(fake.bin);
    const endpoint = `${server.url}aws/`;
    const dir = project({ project: "demo", kms: { provider: "aws", key: "arn:aws:kms:eu-west-1:111122223333:key/abc", endpoint } });
    const env = {
      PATH: `${fake.bin}:${process.env.PATH}`,
      AWS_ACCESS_KEY_ID: AWS_CREDS.accessKeyId,
      AWS_SECRET_ACCESS_KEY: AWS_CREDS.secretAccessKey,
      AWS_SESSION_TOKEN: AWS_CREDS.sessionToken,
    };
    const add = await mlj(dir, ["envs", "add", "prod", "--new-key"], { env });
    expect(add.code).toBe(0);
    expect(add.stderr).toContain("could not create the alias");
    expect(fake.calls()[0]).toBe(`aws kms create-key --endpoint-url ${endpoint} --region eu-west-1 --description miljo: demo prod environment --query KeyMetadata.Arn --output text`);
    expect(fake.calls()[1]).toContain("--alias-name alias/miljo/demo/prod --target-key-id arn:aws:kms:eu-west-1:111122223333:key/new-1");
    expect(JSON.parse(readFileSync(join(dir, "miljo.json"), "utf8")).environments.prod.kms.key).toBe("arn:aws:kms:eu-west-1:111122223333:key/new-1");
    expect((await mlj(dir, ["set", "API_KEY=x", "-e", "prod"], { env })).code).toBe(0);
    expect(readEnv(dir, "prod").meta.kms).toEqual({ provider: "aws", key: "arn:aws:kms:eu-west-1:111122223333:key/new-1" });
  });

  test("refuses before running anything when it can't or shouldn't create a key", async () => {
    const fake = fakeClis({ op: "exit 1" });
    dirs.push(fake.bin);
    const env = { PATH: `${fake.bin}:${process.env.PATH}` };

    const custom = project({ project: "demo", kms: { provider: "command", keyCommand: "printenv TEAM_SECRET" } });
    const res = await mlj(custom, ["envs", "add", "prod", "--new-key"], { env });
    expect(res.code).toBe(1);
    expect(res.stderr).toContain("--new-key creates the key next to the top-level key in miljo.json");

    const op = project({ project: "demo", kms: { provider: "command", keyCommand: 'op read "op://Eng/item/password"' } });
    expect((await mlj(op, ["envs", "add", "dev", "--new-key"], { env })).stderr).toContain('environment "dev" already exists');
    expect(fake.calls()).toEqual([]);
  });
});
