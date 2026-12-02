/**
 * miljo pairing relay: one-time mailboxes that `mlj grant` drops a sealed data
 * key into and `mlj pair` collects it from. It never sees anything readable:
 * the grant is sealed to the receiving machine's key before it gets here.
 *
 *   PUT /v1/m/<id>   store a grant (≤ 4 KB). First write wins; 409 after that.
 *   GET /v1/m/<id>   collect it, with `Authorization: Bearer <token>` where
 *                    id = base64url(sha256(token)). 200 once, then it's gone;
 *                    204 while empty.
 *
 * Each mailbox is a Durable Object, so a read sees the write wherever in the
 * world either side connects from. Grants expire after 10 minutes.
 */

const TTL_MS = 10 * 60_000;
const MAX_BODY = 4096;

// Just the parts of the Workers runtime API used here, so this file needs no type packages.
export interface MailboxStorage {
  get<T>(key: string): Promise<T | undefined>;
  put(key: string, value: unknown): Promise<void>;
  deleteAll(): Promise<void>;
  setAlarm(time: number): Promise<void>;
  deleteAlarm(): Promise<void>;
}
export interface MailboxNamespace {
  idFromName(name: string): unknown;
  get(id: unknown): { fetch(request: Request): Promise<Response> };
}
export interface Env {
  MAILBOX: MailboxNamespace;
}

const reply = (status: number, body?: string) => new Response(body ?? null, { status, headers: { "cache-control": "no-store" } });

async function mailboxId(token: string): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token)));
  let binary = "";
  for (const byte of digest) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname === "/" || url.pathname === "/health") return reply(200, "miljo relay\n");
    const id = /^\/v1\/m\/([\w-]{43})$/.exec(url.pathname)?.[1];
    if (!id) return reply(404, "not found\n");

    let body: string | undefined;
    if (request.method === "PUT") {
      if (Number(request.headers.get("content-length") ?? 0) > MAX_BODY) return reply(413, "too large\n");
      body = await request.text();
      if (body.length > MAX_BODY) return reply(413, "too large\n");
    } else if (request.method === "GET") {
      // Only the machine that made the mailbox knows the token behind its id.
      const token = /^Bearer (\S+)$/.exec(request.headers.get("authorization") ?? "")?.[1];
      if (!token || (await mailboxId(token)) !== id) return reply(403, "forbidden\n");
    } else {
      return reply(405, "method not allowed\n");
    }

    const mailbox = env.MAILBOX.get(env.MAILBOX.idFromName(id));
    return mailbox.fetch(new Request("https://mailbox/", { method: request.method, body }));
  },
};

export class Mailbox {
  constructor(private readonly state: { storage: MailboxStorage }) {}

  async fetch(request: Request): Promise<Response> {
    const storage = this.state.storage;
    const now = Date.now();
    const stored = await storage.get<{ blob: string; expiresAt: number }>("grant");
    const live = stored && stored.expiresAt > now ? stored : undefined;

    if (request.method === "PUT") {
      if (live) return reply(409, "already used\n");
      await storage.put("grant", { blob: await request.text(), expiresAt: now + TTL_MS });
      await storage.setAlarm(now + TTL_MS);
      return reply(201);
    }
    if (!live) return reply(204);
    await storage.deleteAlarm();
    await storage.deleteAll();
    return new Response(live.blob, { status: 200, headers: { "content-type": "application/json", "cache-control": "no-store" } });
  }

  async alarm(): Promise<void> {
    await this.state.storage.deleteAll();
  }
}
