import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { randomBytes } from "node:crypto";
import { cpSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { decodeCode, sendGrant } from "../src/pairing";
import relay, { Mailbox, type MailboxStorage } from "../relay/worker";

const BIN = resolve(import.meta.dir, "../src/bin.ts");
const dirs: string[] = [];
const tmp = (prefix: string) => {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  dirs.push(dir);
  return dir;
};

// --- The real relay Worker, with in-memory Durable Object storage.
class MemoryStorage implements MailboxStorage {
  data = new Map<string, unknown>();
  alarm?: number;
  async get<T>(key: string) {
    return this.data.get(key) as T | undefined;
  }
  async put(key: string, value: unknown) {
    this.data.set(key, structuredClone(value));
  }
  async deleteAll() {
    this.data.clear();
  }
  async setAlarm(time: number) {
    this.alarm = time;
  }
  async deleteAlarm() {
    this.alarm = undefined;
  }
}
const mailboxes = new Map<string, Mailbox>();
const relayEnv = {
  MAILBOX: {
    idFromName: (name: string) => name,
    get: (id: unknown) => {
      const name = id as string;
      if (!mailboxes.has(name)) mailboxes.set(name, new Mailbox({ storage: new MemoryStorage() }));
      return { fetch: (req: Request) => mailboxes.get(name)!.fetch(req) };
    },
  },
};
let server: ReturnType<typeof Bun.serve>;
let relayUrl: string;
const relayCalls: string[] = [];

beforeAll(() => {
  server = Bun.serve({
    port: 0,
    fetch(req) {
      relayCalls.push(`${req.method} ${new URL(req.url).pathname}`);
      return relay.fetch(req, relayEnv);
    },
  });
  relayUrl = `http://localhost:${server.port}`;
});
afterAll(() => {
  server.stop(true);
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true });
});

// --- Two machines: the laptop can reach the key (TEAM_SECRET), the box can't.
const config = { project: "demo", kms: { provider: "command", keyCommand: "printenv TEAM_SECRET" } };
const PRINT = ["sh", "-c", 'printf %s "$DATABASE_URL|$API_KEY"'];

function machine(withKeyAccess: boolean) {
  const home = tmp("miljo-home-");
  return { home, env: { MILJO_HOME: home, ...(withKeyAccess ? { TEAM_SECRET: "hunter2" } : {}) } };
}

async function mlj(cwd: string, args: string[], env: Record<string, string>) {
  const proc = Bun.spawn([process.execPath, BIN, ...args], {
    cwd,
    env: { PATH: process.env.PATH!, HOME: tmpdir(), NO_COLOR: "1", ...env },
    stdin: "ignore",
    stdout: "pipe",
    stderr: "pipe",
  });
  const [stdout, stderr, code] = await Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text(), proc.exited]);
  return { stdout, stderr, code };
}

/** A project with encrypted values, set up on the laptop. */
async function setup() {
  const repo = tmp("miljo-repo-");
  writeFileSync(join(repo, "miljo.json"), JSON.stringify({ ...config, relay: relayUrl }));
  const laptop = machine(true);
  const box = machine(false);
  expect((await mlj(repo, ["set", "DATABASE_URL=postgres://dev", "API_KEY=abc"], laptop.env)).code).toBe(0);
  return { repo, laptop, box };
}

const grantCommand = (stdout: string) => /mlj grant (mlj1_\S+)/.exec(stdout)?.[1];

describe("pairing", () => {
  test("running the app on a machine without KMS access offers pairing, then just works", async () => {
    const { repo, laptop, box } = await setup();

    // No `mlj pair`: the run itself prints the grant command (no terminal, so it exits instead of waiting).
    const first = await mlj(repo, PRINT, box.env);
    expect(first.code).toBe(1);
    expect(first.stderr).toContain("can't decrypt demo/dev yet");
    expect(first.stderr).toContain("waiting for access to demo/dev");
    const code = grantCommand(first.stderr)!;
    expect(decodeCode(code)).toMatchObject({ project: "demo", environment: "dev" });

    // Running again before the grant shows the same code instead of starting over.
    expect(grantCommand((await mlj(repo, PRINT, box.env)).stderr)).toBe(code);

    const grant = await mlj(repo, ["grant", code, "--yes"], laptop.env);
    expect(grant.code).toBe(0);
    expect(grant.stderr).toContain("can now decrypt demo/dev");

    const run = await mlj(repo, PRINT, box.env);
    expect(run).toMatchObject({ code: 0, stdout: "postgres://dev|abc" });
    expect(run.stderr).toContain("now paired");

    // Another checkout (a worktree, a fresh clone) uses the stored key without the relay or the KMS.
    const worktree = tmp("miljo-worktree-");
    cpSync(repo, worktree, { recursive: true });
    const before = relayCalls.length;
    expect(await mlj(worktree, PRINT, box.env)).toMatchObject({ code: 0, stdout: "postgres://dev|abc" });
    expect((await mlj(worktree, ["envs", "--check"], box.env)).stdout).toContain("yes");
    expect(relayCalls.length).toBe(before);

    // The box can also edit values: it has the data key, and editing doesn't need the KMS.
    expect((await mlj(repo, ["set", "API_KEY=changed"], box.env)).code).toBe(0);
    expect((await mlj(repo, ["get", "API_KEY"], laptop.env)).stdout).toBe("changed\n");
  });

  test("explicit mlj pair prints the grant command on stdout", async () => {
    const { repo, laptop, box } = await setup();
    const pair = await mlj(repo, ["pair", "--name", "devbox"], box.env);
    expect(pair.code).toBe(0);
    const code = grantCommand(pair.stdout)!;
    expect(decodeCode(code).machine).toBe("devbox");
    await mlj(repo, ["grant", code, "--yes"], laptop.env);
    expect(await mlj(repo, PRINT, box.env)).toMatchObject({ code: 0, stdout: "postgres://dev|abc" });
  });

  test("no pairing offer from envs --check, in CI, or without a relay", async () => {
    const { repo, box } = await setup();
    const check = await mlj(repo, ["envs", "--check"], box.env);
    expect(check.stdout).toContain("no:");
    expect(check.stderr).not.toContain("mlj grant");
    expect(readdirSync(box.home)).toEqual([]);

    const ci = await mlj(repo, PRINT, { ...box.env, CI: "true" });
    expect(ci.code).toBe(1);
    expect(ci.stderr).not.toContain("mlj grant");
    expect(ci.stderr).toContain("mlj pair -e dev");

    writeFileSync(join(repo, "miljo.json"), JSON.stringify(config));
    const noRelay = await mlj(repo, PRINT, box.env);
    expect(noRelay.stderr).not.toContain("mlj grant");
    expect(noRelay.stderr).toContain("mlj pair -e dev");
  });

  test("mlj rotate cuts a paired machine off", async () => {
    const { repo, laptop, box } = await setup();
    const code = grantCommand((await mlj(repo, ["pair"], box.env)).stdout)!;
    await mlj(repo, ["grant", code, "--yes"], laptop.env);
    expect((await mlj(repo, PRINT, box.env)).code).toBe(0);

    expect((await mlj(repo, ["rotate"], laptop.env)).code).toBe(0);
    // The stored key no longer matches, so the box is offered a fresh pairing.
    const after = await mlj(repo, PRINT, box.env);
    expect(after.code).toBe(1);
    expect(grantCommand(after.stderr)).toBeDefined();
    expect(grantCommand(after.stderr)).not.toBe(code);
  });

  test("a key planted in the mailbox by someone who saw the code is rejected", async () => {
    const { repo, box } = await setup();
    const code = grantCommand((await mlj(repo, ["pair"], box.env)).stdout)!;
    await sendGrant(decodeCode(code), randomBytes(32));

    const run = await mlj(repo, PRINT, box.env);
    expect(run.code).toBe(1);
    expect(run.stderr).toContain("isn't the data key");
    // Nothing was stored, the planted pairing is used up, and the box offers a new one.
    const fresh = grantCommand(run.stderr);
    expect(fresh).toBeDefined();
    expect(decodeCode(fresh!).mailbox).not.toBe(decodeCode(code).mailbox);
    const state = JSON.parse(readFileSync(join(box.home, "machine.json"), "utf8"));
    expect(state.keys).toEqual({});
    expect(Object.values(state.pending).map((p: any) => p.mailbox)).toEqual([decodeCode(fresh!).mailbox]);
  });

  test("grant checks the code against this checkout and asks before sending", async () => {
    const { repo, laptop, box } = await setup();
    const code = grantCommand((await mlj(repo, ["pair"], box.env)).stdout)!;

    const noConfirm = await mlj(repo, ["grant", code], laptop.env);
    expect(noConfirm.code).toBe(1);
    expect(noConfirm.stderr).toContain("without confirmation");

    const other = tmp("miljo-other-");
    writeFileSync(join(other, "miljo.json"), JSON.stringify({ ...config, project: "other" }));
    expect((await mlj(other, ["grant", code, "--yes"], laptop.env)).stderr).toContain('this code is for project "demo"');

    // The laptop's file moved on (rotated) since the box made its code.
    const rotated = tmp("miljo-rotated-");
    cpSync(repo, rotated, { recursive: true });
    await mlj(rotated, ["rotate"], laptop.env);
    expect((await mlj(rotated, ["grant", code, "--yes"], laptop.env)).stderr).toContain("same version");

    expect((await mlj(repo, ["grant", "mlj1_garbage", "--yes"], laptop.env)).stderr).toContain("isn't a valid pairing code");

    // Granting twice before the box collects: the mailbox keeps the first.
    expect((await mlj(repo, ["grant", code, "--yes"], laptop.env)).code).toBe(0);
    expect((await mlj(repo, ["grant", code, "--yes"], laptop.env)).stderr).toContain("already used");
  });

  test("unpair forgets the key", async () => {
    const { repo, laptop, box } = await setup();
    const code = grantCommand((await mlj(repo, ["pair"], box.env)).stdout)!;
    await mlj(repo, ["grant", code, "--yes"], laptop.env);
    expect((await mlj(repo, PRINT, box.env)).code).toBe(0);
    expect((await mlj(repo, ["pair"], box.env)).stderr).toContain("already paired");

    expect((await mlj(repo, ["unpair"], box.env)).stderr).toContain("forgot its key");
    expect((await mlj(repo, PRINT, box.env)).code).toBe(1);
  });

  test("pair needs a relay and something to pair for", async () => {
    const repo = tmp("miljo-repo-");
    writeFileSync(join(repo, "miljo.json"), JSON.stringify(config));
    const laptop = machine(true);
    const box = machine(false);
    expect((await mlj(repo, ["pair"], box.env)).stderr).toContain("no env file");
    await mlj(repo, ["set", "API_KEY=abc"], laptop.env);
    expect((await mlj(repo, ["pair"], box.env)).stderr).toContain("no relay configured");
    expect((await mlj(repo, ["pair", "--relay", "http://example.com"], box.env)).stderr).toContain("must use https");
  });
});

describe("relay", () => {
  const id = "a".repeat(43);
  const call = (method: string, path: string, init: RequestInit = {}) => relay.fetch(new Request(`https://relay${path}`, { method, ...init }), relayEnv);

  test("only the mailbox owner can read, once", async () => {
    const token = "secret-token";
    const digest = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token))).toString("base64url");
    expect((await call("PUT", `/v1/m/${digest}`, { body: '{"x":1}' })).status).toBe(201);
    expect((await call("GET", `/v1/m/${digest}`)).status).toBe(403);
    expect((await call("GET", `/v1/m/${digest}`, { headers: { authorization: "Bearer wrong" } })).status).toBe(403);
    const ok = await call("GET", `/v1/m/${digest}`, { headers: { authorization: `Bearer ${token}` } });
    expect(ok.status).toBe(200);
    expect(await ok.text()).toBe('{"x":1}');
    expect((await call("GET", `/v1/m/${digest}`, { headers: { authorization: `Bearer ${token}` } })).status).toBe(204);
  });

  test("rejects big bodies, bad paths and other methods", async () => {
    expect((await call("PUT", `/v1/m/${id}`, { body: "x".repeat(5000) })).status).toBe(413);
    expect((await call("PUT", "/v1/m/short", { body: "{}" })).status).toBe(404);
    expect((await call("DELETE", `/v1/m/${id}`)).status).toBe(405);
  });
});
