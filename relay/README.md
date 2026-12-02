# miljo relay

The mailbox `mlj pair` and `mlj grant` use to hand an environment's data key to another machine. It's a Cloudflare Worker with one Durable Object per mailbox, and it runs on the Workers free plan.

The relay never sees anything readable. `mlj grant` seals the data key to the receiving machine's public key before sending it, and the relay only stores that sealed blob, for at most 10 minutes. Running your own relay is about availability and control, not secrecy.

## Deploy

```sh
cd relay
npx wrangler login
npx wrangler deploy
```

Wrangler prints the URL, e.g. `https://miljo-relay.<you>.workers.dev`. Point miljo at it in any of these ways, in order of precedence:

- `mlj pair --relay https://…`
- `MILJO_RELAY=https://…`
- `"relay": "https://…"` in `miljo.json`, so the whole team uses it

Only the machine running `mlj pair` needs to know the relay: the code it prints carries the URL to `mlj grant`.

## API

| Request | Result |
|---|---|
| `PUT /v1/m/<id>` with a body ≤ 4 KB | `201`, or `409` if the mailbox already holds a grant |
| `GET /v1/m/<id>` with `Authorization: Bearer <token>` | `200` with the grant, once; `204` while empty; `403` unless `id` is `base64url(sha256(token))` |

Mailbox ids are 43 characters of base64url. Grants are deleted when read, or after 10 minutes.

## Abuse

Anyone can write to a mailbox whose id they know, so a public relay can be used to store up to 4 KB for 10 minutes. If that matters for your deployment, add a [rate limiting rule](https://developers.cloudflare.com/waf/rate-limiting-rules/) for `/v1/m/*` in the Cloudflare dashboard.
