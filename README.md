<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/MikkelWestermann/miljo/main/assets/logo-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/MikkelWestermann/miljo/main/assets/logo-light.png">
    <img src="https://raw.githubusercontent.com/MikkelWestermann/miljo/main/assets/logo-light.png" alt="miljo" width="320">
  </picture>
</p>

<p align="center">
  <b>Commit your <code>.env</code>. Encrypted with the KMS your team already uses.</b>
</p>

<p align="center">
  <code>npm i -D mlj-cli</code>, then <code>mlj next dev</code>
</p>

<p align="center">
  Zero dependencies, zero config, no cloud SDKs. About 35 KB to download.
</p>

---

Every team has the same ritual. Someone joins, clones the repo, runs `npm run dev`, and it crashes because there's no `.env`. Then they ask in Slack and someone pastes a block of secrets into a DM. Three weeks later a new variable lands on `main`, half the team's apps break, and the ritual starts again.

The `.env` file is the one part of a project that doesn't live with the code. It isn't versioned, reviewed or diffed, and it's shared in the least safe way available.

miljo puts it back in the repo. Variable names stay readable and every value is encrypted. Decryption goes through the cloud KMS you already pay for (AWS, Google Cloud, Azure) or 1Password, so **access to secrets is just IAM**. Give someone decrypt on the key and `git pull` gives them a working environment. Take it away and they can't decrypt anything after that.

```sh
git clone git@github.com:acme/web.git && cd web
aws sso login        # or gcloud auth login, az login, op signin
npm install && npm run dev
```

That's the whole onboarding. There's no passphrase, nothing to paste, and no plaintext written to disk.

### Built for coding agents

Coding agents broke the old `.env` workflow in two ways.

**Every agent gets a fresh checkout.** Claude Code, Codex, Cursor and friends spin up git worktrees and cloud sandboxes to work in parallel. A git-ignored `.env` isn't in any of them, so the agent's first `npm run dev` crashes and someone copies secrets around by hand. With miljo the env is committed, so every worktree and sandbox has it. If the agent's environment can use the key, the app just runs.

**Agents read everything in the repo.** A plaintext `.env` is one file read away from a model's context window, a log or a pasted snippet. With miljo the committed file holds only ciphertext. Values are decrypted into the process when it starts and never written to disk.

**Agent machines don't need your cloud login.** On a VPS, a remote T3 Code server or an agent sandbox, just run your app. When the machine can't decrypt, miljo prints an `mlj grant` command; run it on your laptop to approve. The machine gets that one file's key and nothing else: no cloud credentials, no access to other files, and every worktree on it just works (see [Other machines](#other-machines-mlj-pair)). Or, if the machine runs in your cloud, give its role decrypt on the dev key.

miljo isn't a sandbox. An agent running commands as you, with your cloud login, can decrypt what you can (`mlj get NAME`), and personal values in `.env.local` stay plaintext. Scope what agents can reach through the credentials you give them.

### Where the idea comes from

miljo borrows from tools that got this right:

- **[dotenvx](https://dotenvx.com)** showed that an encrypted `.env` can be committed and still look like a `.env`, with readable names, encrypted values and normal diffs. miljo keeps that format. The difference is that there's no private key to hand out: the key that unlocks the file sits in your KMS.
- **[Pulumi secrets](https://www.pulumi.com/docs/iac/concepts/secrets/)** use envelope encryption: a per-stack data key wrapped by AWS KMS, GCP KMS, Azure Key Vault or a passphrase. miljo does the same per env file, so a launch costs one KMS call and permissions are managed where you already manage them.
- **[Theo on why we can't commit `.env` files](https://www.youtube.com/shorts/hkWc6ubZlP8)** made the case that secrets belong in the repo next to the code, as long as they're encrypted and access is handled somewhere sensible. miljo is our attempt at doing that with as little ceremony as possible.

*Miljø* is Danish and Norwegian for "environment".

## Install

```sh
npm i -D mlj-cli      # or bun add -d / pnpm add -D
```

**Zero dependencies.** The package is a single ~66 KB file (~35 KB download) with nothing in `dependencies`, so installing it adds no transitive packages to your lockfile and nothing to audit beyond miljo itself. It talks to each KMS over its REST API, so you don't need any cloud SDKs either.

Wrap the commands that need your env:

```json
{
  "scripts": {
    "dev": "mlj next dev"
  }
}
```

Then run [`mlj init`](#quick-start) once to pick a key and encrypt what you have. After that, clone the repo, log in to your cloud as usual (`aws sso login`, `gcloud auth login`, `az login`) and `npm run dev`. Who can decrypt is decided by cloud IAM.

## How it works

Each env file is an ordinary `.env` file, committed to git:

```sh
#miljo encrypted env. Names are readable; values need KMS access. Edit with `mlj set` or `mlj encrypt`.
#miljo {"v":1,"project":"acme-web","name":"dev","kms":{"provider":"aws","key":"arn:aws:kms:…"},"wrappedKey":"AQICAHh…","keyId":"3f9a07c2"}
# Database
DATABASE_URL=encrypted:3f9a07c2:5HKVBNnqzoRNL2TmMdhVc/jw7fr8Nkl5…
STRIPE_SECRET_KEY=encrypted:3f9a07c2:50qSeMCdQaf1XdtflY7S59I4KnNbXq…
PORT=3000
```

The files use envelope encryption, as in Pulumi and dotenvx:

- Each env file has its own random 32-byte **data key**. Every `encrypted:` value is AES-256-GCM ciphertext under it.
- Your **KMS wraps only the data key**, which is stored in the `#miljo` header. A launch costs one KMS call however many variables the file has.
- Variable names, comments and order stay readable, so diffs, reviews and merges work like a normal `.env` file. Lines without `encrypted:` are plaintext and are injected as-is, which suits non-secrets such as `PORT`.

Each value is bound to its project, its file and its variable name as authenticated data. A ciphertext copied to another variable or file won't decrypt. If any value fails to decrypt, miljo exits without starting your command.

**The header is all miljo needs.** It names the key that wraps the data key, so there's no config file to keep in sync: clone, log in to your cloud, run. A header never holds commands, profiles or endpoints. Those come only from you (flags, variables or an optional `miljo.json`), and a header that contains them is rejected. An Azure key named in a header must be on a real Key Vault domain, so an edited header can't send your token anywhere else.

## Quick start

```sh
npx mlj-cli init
```

The setup wizard looks at your project before it asks anything:

- **Framework:** Next.js, Vite, SvelteKit, Astro, Nuxt, React Router/Remix, Expo, NestJS
- **Package manager:** from your lockfile
- **Env files:** your existing `.env*` files
- **Cloud CLIs:** whether `aws`, `gcloud`, `az` or `op` is installed

It then asks where the key lives (AWS KMS, Google Cloud KMS, Azure Key Vault, 1Password, or a custom command) and which file to import. If that provider's CLI is installed and logged in, it can **create the key for you**, or let you pick one you already have (see [Creating keys](#creating-keys)). It also asks whether to keep a personal `.env.local`, and which of its values are personal rather than shared. It shows the plan before writing anything:

```
Plan
  new key       AWS KMS key alias/miljo/acme-web in eu-west-1 (about $1/month)
  miljo.json    local
  .env.dev      encrypt 2 from .env.local: DATABASE_URL, STRIPE_SECRET_KEY, with the new key
  .env.local    keep only your MY_DEBUG; the rest now live in .env.dev
  .gitignore    add !.env.dev
  package.json  "dev": mlj next dev --turbo

  The key is created with your own CLI login:
  $ aws kms create-key --region eu-west-1 --description 'miljo: shared env for acme-web' --query KeyMetadata.Arn --output text
  $ aws kms create-alias --region eu-west-1 --alias-name alias/miljo/acme-web --target-key-id '<new key ARN>'
```

Nothing is created or written until you approve the plan. A key is created first; if that fails, nothing else happens. It encrypts `.env.dev` and checks that the key can decrypt it again before it removes anything from `.env.local`. If your key access isn't set up yet, it leaves your files as they were. It only writes `miljo.json` for what can't go in the env file, here the personal overrides file.

To script setup (CI, templates), pass flags instead:

```sh
mlj init --provider aws --key arn:aws:kms:eu-west-1:123456789012:key/dev-key   # creates .env.dev, nothing else
mlj import .env.local          # encrypt what you have today into .env.dev
mlj set STRIPE_SECRET_KEY      # prompts without echo; or: pbpaste | mlj set STRIPE_SECRET_KEY
```

After that, teammates run `git pull && npm install && npm run dev`.

If your `.gitignore` ignores `.env*` (Next.js does by default), add `!.env.dev` so the encrypted file is committed. The wizard does this for you, and `mlj` warns you when it isn't done.

## Personal overrides (`.env.local`)

The shared file holds what the team agrees on. Your machine sometimes needs something else: your own database, a debug flag. Opt in with `"local"` in `miljo.json`, or per command with `--local .env.local` or `MILJO_LOCAL=.env.local`:

```json
{ "local": ".env.local" }
```

Precedence, highest first:

1. Variables exported in your shell or CI. Use `--override` to put the files first.
2. `.env.local`, your plaintext file. It must be git-ignored, and miljo warns when it isn't.
3. `.env.dev`, the shared encrypted file.

`mlj` lists the names it took from the overrides file on every run, so an override never goes unnoticed:

```
[miljo] .env.dev: injected 14 variables; .env.local overrode DATABASE_URL, MY_DEBUG
```

Teammates without the file get the shared values.

**This has to be explicit.** Without `local`, miljo ignores `.env.local`. Your framework may still load the file itself, but only for variables that miljo didn't set. Next.js and Vite never replace a variable that's already set, so they can't override shared values.

**On Bun's runtime** (`bun mlj.js`, `bunx --bun mlj`, `bun --bun run dev`), Bun loads `.env`, `.env.local` and similar files into the process before miljo starts. miljo removes those values (matching both name and value) so the rules above still hold. Node, Bun running as `node`, and the compiled binaries don't load these files at all.

## Files

Every env file is self-contained: its header names its key. Use as many as you like, each with the same key or its own:

```sh
mlj set -f .env.staging API_KEY       # a new file: offers to reuse .env.dev's key
mlj set -f .env.staging --provider aws --key arn:aws:kms:eu-west-1:123456789012:key/staging API_KEY   # or its own key
mlj encrypt -f .env.staging           # encrypt an existing plaintext file in place
mlj -f .env.staging next dev          # or MILJO_FILE=.env.staging npm run dev
mlj -f .env.staging ls                # its names, and which key it uses
```

- **The file is chosen by** `-f <path>`, then `$MILJO_FILE`, then `"file"` in `miljo.json`, then `.env.dev`.
- **Access control comes from the keys.** Give a file its own key and grant decrypt on it only to the people (and CI roles) who should have it. Everyone else can still run `.env.dev`, see which variables `.env.staging` has, and even `rm` one, but can't read the values.
- **A new file needs a key.** In a terminal miljo offers the key of an encrypted file next to it. Otherwise pass `--provider`/`--key`, or set `"kms"` in `miljo.json`, and miljo prints the flags to copy.

Framework note: Next.js auto-loads `.env.development`, `.env.production` and `.env.local`, and Vite auto-loads `.env.[mode]`. Variables that miljo has already put in the environment take precedence over those files, so running through `mlj` works either way. Without `mlj`, though, an encrypted file with one of those names would hand the app `encrypted:…` strings. Names like `.env.dev` and `.env.staging` avoid this for Next.js.

## Configuration (optional)

miljo works without a config file. `miljo.json`, found by walking up from the current directory, is for defaults and for what can't live in a committed env file. Every setting can also be given per command:

| Setting | Flag | Variable | `miljo.json` |
|---|---|---|---|
| Env file (default `.env.dev`) | `-f <path>` | `MILJO_FILE` | `"file"` |
| Key for new files, and settings for that provider (`profile`, `endpoint`, `tokenCommand`, …) | `--provider` + `--key` | | `"kms"` |
| Custom key command (see [`command`](#bring-your-own-command)) | `--provider command --key "<cmd>"` | `MILJO_KEY_COMMAND`, or `MILJO_WRAP_COMMAND` + `MILJO_UNWRAP_COMMAND` | `"kms"` |
| Personal overrides file | `--local <path>` | `MILJO_LOCAL` | `"local"` |
| Relay for [other machines](#other-machines-mlj-pair) | `--relay <url>` | `MILJO_RELAY` | `"relay"` |
| Project name for new files (default: `package.json` name, then the directory) | `--project <name>` | `MILJO_PROJECT` | `"project"` |

Flags win over variables, which win over `miljo.json`. Paths in `miljo.json` are relative to it.

```json
{
  "kms": { "provider": "aws", "key": "arn:aws:kms:eu-west-1:123456789012:key/dev-key", "profile": "dev" },
  "local": ".env.local"
}
```

### Creating keys

miljo creates keys with the provider's own CLI, so it uses your existing login, profile and permissions, and prints every command it runs:

| Provider | What gets created | Cost |
|---|---|---|
| AWS | `aws kms create-key` (symmetric) plus the alias `alias/miljo/<project>`, in the region you choose | about $1/month per key |
| Google Cloud | `gcloud kms keys create <project> --purpose encryption` in key ring `miljo` (created if missing) | about $0.06/month |
| Azure | `az keyvault key create --kty RSA --size 3072` in a Key Vault you pick (the vault must exist) | per operation, cents |
| 1Password | `op item create --category password --generate-password` in a vault you pick | none |

In `mlj init` you pick the region, project or vault. Afterwards miljo prints the command or step that grants teammates access, for example `gcloud kms keys add-iam-policy-binding … --role roles/cloudkms.cryptoKeyEncrypterDecrypter`. It never changes access itself. Who can decrypt is your decision.

## Other machines (`mlj pair`)

A VPS, a remote dev server or an agent sandbox can run your app without any cloud credentials. Once a [relay](#relay) is configured, there's nothing else to set up: run your app there as usual, and when miljo can't decrypt, it tells you what to run on a machine that can:

```sh
# on the VPS
$ npm run dev
miljo: this machine can't decrypt .env.dev yet
  gcp access token: `gcloud auth print-access-token` exited with code 1

To give "devbox" access to .env.dev, run this on a machine that can decrypt it,
in a checkout of acme-web (valid for 10 more minutes):

  mlj grant mlj1_eyJyIjoiaHR0cHM6Ly9…

waiting for it… (Ctrl+C is fine: running mlj here again picks it up later)
```

```sh
# on your laptop
$ mlj grant mlj1_eyJyIjoiaHR0cHM6Ly9…
? Give "devbox" access to .env.dev? Anything running there will be able to read its values (y/N) y
[miljo] sent: "devbox" can now decrypt .env.dev (through relay…, end-to-end encrypted)
```

The VPS picks the key up and the app starts. When an agent runs the command instead, there's no terminal to wait in, so miljo prints the same instructions and exits; the agent shows you the `mlj grant` line, and its next run works. Running again before you grant shows the same code. `mlj pair` does the same thing ahead of time.

miljo tries, in order: a key this machine already has, the KMS with whatever cloud login the machine has, and only then pairing. After pairing, the machine decrypts locally: no KMS call, no relay, nothing to log in to. In CI (`$CI` set) miljo never offers pairing.

- **Per machine, not per checkout.** The key is stored for your OS user (`~/.local/share/miljo`, readable only by you), so every clone and worktree of the project on that machine uses it.
- **One file at a time.** Pairing for `.env.dev` gives nothing for `.env.staging`.
- **Revoking:** `mlj rotate` on a machine with KMS access gives the file a new data key. Every paired machine then has to pair again. As with any revocation, rotate the actual credentials too if the machine shouldn't keep what it has already seen. `mlj unpair` on the machine just deletes its key.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/MikkelWestermann/miljo/main/assets/pairing-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/MikkelWestermann/miljo/main/assets/pairing-light.svg">
    <img src="https://raw.githubusercontent.com/MikkelWestermann/miljo/main/assets/pairing-light.svg" alt="Pairing: the VPS makes a throwaway keypair and shows a code; you copy it to your laptop, which unlocks the data key with the KMS, seals it to the VPS's public key and drops it in a relay mailbox; the VPS collects it with a token only it knows, opens it, checks it against .env.dev and stores it." width="960">
  </picture>
</p>

How it stays secure:

- `mlj pair` makes a throwaway X25519 keypair. The code holds only its **public** key and a mailbox id.
- `mlj grant` unlocks the data key with your own KMS access, seals it to that public key (X25519 + HKDF + AES-256-GCM, bound to the project and file) and leaves it in the mailbox. Only the machine holding the private key can open it.
- The relay only ever holds that sealed blob, for at most 10 minutes. It can't swap in its own key, because `mlj grant` takes the public key from the code you pasted. It can't hand the mailbox to anyone else either, because collecting it needs a token only the pairing machine has.
- Someone who sees the code could drop a fake key in the mailbox. The machine only accepts a key that decrypts the values already in its env file, so a fake one is rejected.
- Only run `mlj grant` with codes from machines you control: whoever made the code gets that file's values.

### Relay

The relay is a ~100-line Cloudflare Worker in [`relay/`](relay/). Deploy your own and point miljo at it with `"relay": "https://…"` in `miljo.json`, `$MILJO_RELAY` or `--relay`.

## Commands

| Command | |
|---|---|
| `mlj <command> [args…]` | Run a command with the env file's values. Same as `mlj run -- <command>`. |
| `mlj init` | Guided setup in a terminal. Or script it with `--provider` and `--key` (plus `-f`, `--project`, `--local`). |
| `mlj set NAME…` / `mlj set NAME=value` | Set encrypted values. Prompts with hidden input, or reads stdin when piped. Add `--plain` for non-secrets. |
| `mlj get NAME` | Print one value. |
| `mlj ls` | List names, marking plaintext ones, and show which key the file uses. Needs no KMS access. |
| `mlj rm NAME…` | Remove values. Needs no KMS access. |
| `mlj encrypt [NAME…]` | Encrypt the plaintext values in the env file in place, either all of them or just the named ones. |
| `mlj import <file>` | Encrypt every value from another dotenv file (e.g. `.env.local`) into this file. |
| `mlj export [--format dotenv\|json\|shell]` | Print everything decrypted, e.g. `eval "$(mlj export --format shell)"`. |
| `mlj shell` | Open `$SHELL` with the env loaded. |
| `mlj rotate [--provider p --key k]` | Generate a new data key. With `--provider`/`--key`, move the file to another key. |
| `mlj pair [--name <machine>]` | Pair ahead of time. Usually unnecessary: any command that can’t decrypt offers pairing itself. See [Other machines](#other-machines-mlj-pair). |
| `mlj grant <code> [--yes]` | On a machine with access: send the file's data key to the machine that printed the code. |
| `mlj unpair` | Delete this machine's stored key for the file. |

Options go **before** the command you run: `mlj -f .env.staging --override vite`.

- `-f, --file <path>`: which env file to use. See [Configuration](#configuration-optional) for `--provider`, `--key`, `--local`, `--relay` and `--project`.
- `-c, --config <path>`: config file. Defaults to the nearest `miljo.json` walking up from the cwd, if there is one.
- `--override`: decrypted values replace variables already set. By default, anything already exported in your shell or CI wins, as with dotenv.
- `-q, --quiet`: no status line.

`mlj` spawns the command directly with no shell. It inherits stdio, forwards signals, and exits with the child's exit code, so Ctrl+C and CI behave as if miljo weren't there. `node_modules/.bin` is added to `PATH`, so `npx mlj next dev` works outside package scripts.

If your command has the same name as a miljo subcommand (`ls`, `set`, …), use `mlj -- ls`.

## Providers

The built-in providers call each KMS's REST API directly and borrow the login you already have. miljo needs no cloud SDKs; you only need the cloud's own CLI installed.

You name a key once, when a file is created (`mlj init`, or `--provider`/`--key`), and its header remembers it. The JSON below is the `"kms"` form for `miljo.json`. Settings such as `profile`, `endpoint` and `tokenCommand` only ever come from there, and apply to every file that uses that provider.

**AWS KMS** (`Encrypt` / `Decrypt`, symmetric key)

```json
{ "provider": "aws", "key": "arn:aws:kms:eu-west-1:123456789012:key/…", "profile": "dev" }
```

- Credentials come from `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` / `AWS_SESSION_TOKEN`, for example in CI with OIDC. Otherwise miljo runs `aws configure export-credentials --format process`, which covers SSO, profiles and assume-role (AWS CLI v2).
- The region comes from the key ARN. Use an ARN, or set `region`.
- Optional fields: `profile`, `region`, `credentialsCommand` (anything that prints `credential_process` JSON, e.g. `aws-vault export --format=json dev`), and `endpoint`. `AWS_ENDPOINT_URL_KMS` is also honored.
- The encryption context is `{ "miljo-project": …, "miljo-name": … }` (the name comes from the file, e.g. `dev` for `.env.dev`), so you can scope IAM policies with `kms:EncryptionContext:miljo-name`.

**Google Cloud KMS** (`encrypt` / `decrypt`, symmetric key)

```json
{ "provider": "gcp", "key": "projects/acme/locations/europe-west1/keyRings/dev/cryptoKeys/miljo" }
```

- The token comes from `GOOGLE_OAUTH_ACCESS_TOKEN` if set. Otherwise miljo runs `gcloud auth print-access-token`. Override it with `tokenCommand`, e.g. `gcloud auth application-default print-access-token`.
- Roles: `roles/cloudkms.cryptoKeyDecrypter` to run; add `…Encrypter` to edit values.

**Azure Key Vault** (`wrapKey` / `unwrapKey`, RSA key, `RSA-OAEP-256`)

```json
{ "provider": "azure", "key": "https://acme-dev.vault.azure.net/keys/miljo" }
```

- The token comes from `az account get-access-token --resource https://vault.azure.net`. Override it with `tokenCommand`.
- miljo stores the versioned key id, so the file keeps working after you rotate the key in Key Vault.
- Permissions: `unwrapKey` to run; add `wrapKey` and `get` to edit values (the "Key Vault Crypto User" role covers all three).

**1Password** (a generated secret in a shared vault)

```json
{ "provider": "1password", "key": "op://Engineering/miljo acme-web/password" }
```

- miljo runs `op read <reference>` itself and derives a key from the secret with scrypt, so the reference can live in the header and the file needs no config. `mlj init` can create the item for you.
- Access: everyone who can read the item (usually: the vault) can decrypt.

### Bring your own: `command`

You can plug in anything that can produce a secret, or wrap and unwrap one.

**`keyCommand`**: a command that prints a team secret. miljo derives a key from it with scrypt and wraps the data key locally. The wrapped key is committed, so anyone who can read the repo can try to guess the secret offline. Use a long random secret; miljo warns when it is shorter than 20 characters.

```json
{ "provider": "command", "keyCommand": "vault kv get -field=key secret/miljo" }
```

Other examples: `doppler secrets get MILJO_KEY --plain`, `security find-generic-password -s miljo -w`, or `printenv MILJO_KEY` in CI.

A command never comes from an env file, where any pull request could change it. Give it in `miljo.json`, with `MILJO_KEY_COMMAND`, or with `--provider command --key "<command>"`.

**`wrapCommand` + `unwrapCommand`**: delegate the wrapping completely, KMS-style.

- `wrapCommand` gets the base64 data key on stdin and prints the wrapped form (any single-line string).
- `unwrapCommand` gets that string on stdin and prints the base64 data key.

```json
{
  "provider": "command",
  "wrapCommand": "base64 -d | age -r age1… | base64 -w0",
  "unwrapCommand": "base64 -d | age -d -i ~/.config/age/key.txt | base64 -w0"
}
```

Commands run through your shell, from the directory you run `mlj` in, with `MILJO_PROJECT` and `MILJO_NAME` (the file's name, e.g. `dev`) set. Their stderr and the terminal stay attached, so login prompts and biometrics work.

## Permissions and revocation

- **Running the app** needs only *decrypt/unwrap* on the file's key. **Editing values** (`set`, `encrypt`, `import`, `rotate`) also needs *encrypt/wrap*. `ls`, `rm` and `set --plain` need neither.
- **Removing someone's IAM access** stops them decrypting from then on. It can't take back credentials they've already seen. When that matters, rotate the underlying credential (the database password and so on), then `mlj set` it.
- **Paired machines** (`mlj pair`) hold the file's data key itself, so removing IAM access doesn't affect them. `mlj rotate` does: it cuts off every paired machine at once.
- **`mlj rotate`** issues a new data key, for example after offboarding someone. `mlj rotate --provider … --key …` moves the file to another key.
- **Merges:** two branches that add different variables merge cleanly. `mlj rotate` changes the data key, so values set on another branch in the meantime were encrypted with the old one. Git may merge that without a conflict. Each value records a short fingerprint of its data key (`encrypted:<keyId>:…`), so miljo names exactly which values need `mlj set` again instead of failing on the first one.

## Distribution

- **npm (default):** the package ships `dist/mlj.js`, a single ~66 KB bundle with no dependencies. It runs on Node ≥ 18 or Bun, so as a dev dependency it costs almost nothing.
- **Standalone binaries:** `bun run compile` builds self-contained executables for linux, macOS and Windows (x64/arm64) in `dist/bin/`. They're about 80 MB each because they embed the Bun runtime. Use them for GitHub releases or non-JS projects. They're built with `.env` autoloading disabled, so only miljo decides what reaches your command.

```sh
bun install
bun test           # unit tests + CLI tests against fake AWS/GCP/Azure endpoints
bun run typecheck
bun run build      # dist/mlj.js
bun run compile    # dist/bin/mlj-<platform>
```
