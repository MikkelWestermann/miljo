import type { AwsKms, AzureKms, GcpKms, KmsConfig } from "./config";
import { MiljoError } from "./errors";
import { capture, formatArgv } from "./shell";
import { dim, warn } from "./ui";

/*
 * Creating keys for people who don't have one yet. Everything goes through
 * the provider's own CLI (aws, gcloud, az, op), so it uses the login, profile
 * and permissions they already have, and they can see exactly what runs.
 */

/** A key to create. `base` carries settings (profile, endpoint, ...) over from the key it sits next to. */
export type NewKey =
  | { provider: "aws"; region: string; alias: string; description: string; base?: Omit<AwsKms, "key" | "region"> }
  | { provider: "gcp"; project: string; location: string; keyRing: string; key: string; base?: Omit<GcpKms, "key"> }
  | { provider: "azure"; vault: string; name: string; base?: Omit<AzureKms, "key"> }
  | { provider: "1password"; vault: string; title: string };

/** A name made of the allowed characters only. */
export const slug = (s: string, disallowed: RegExp) => s.replace(disallowed, "-").replace(/^-+|-+$/g, "") || "app";

/** What gets created and roughly what it costs, so nobody is surprised by a bill. */
export function describeNewKey(k: NewKey): string {
  switch (k.provider) {
    case "aws":
      return `AWS KMS key ${k.alias} in ${k.region} (about $1/month)`;
    case "gcp":
      return `Cloud KMS key ${k.key} in projects/${k.project}/locations/${k.location}/keyRings/${k.keyRing} (about $0.06/month)`;
    case "azure":
      return `RSA key ${k.name} in Key Vault ${k.vault} (billed per operation, cents)`;
    case "1password":
      return `1Password item "${k.title}" with a generated secret, in vault "${k.vault}"`;
  }
}

/** The commands `createKey` runs. Shown in the plan before anything is created. */
export function keyCommands(k: NewKey, arn = "<new key ARN>"): string[][] {
  switch (k.provider) {
    case "aws": {
      const common = [
        ...(k.base?.profile ? ["--profile", k.base.profile] : []),
        ...(k.base?.endpoint ? ["--endpoint-url", k.base.endpoint] : []),
        "--region",
        k.region,
      ];
      return [
        ["aws", "kms", "create-key", ...common, "--description", k.description, "--query", "KeyMetadata.Arn", "--output", "text"],
        ["aws", "kms", "create-alias", ...common, "--alias-name", k.alias, "--target-key-id", arn],
      ];
    }
    case "gcp": {
      const where = ["--location", k.location, "--project", k.project];
      return [
        ["gcloud", "kms", "keyrings", "create", k.keyRing, ...where, "--quiet"],
        ["gcloud", "kms", "keys", "create", k.key, "--keyring", k.keyRing, ...where, "--purpose", "encryption", "--quiet"],
      ];
    }
    case "azure":
      return [
        ["az", "keyvault", "key", "create", "--vault-name", k.vault, "--name", k.name, "--kty", "RSA", "--size", "3072", "--ops", "wrapKey", "unwrapKey", "--query", "key.kid", "-o", "tsv"],
      ];
    case "1password":
      return [
        ["op", "item", "create", "--category", "password", "--vault", k.vault, "--title", k.title, "--generate-password=letters,digits,40", "--format", "json"],
      ];
  }
}

/** Create the key and return the miljo.json config that uses it. */
export async function createKey(k: NewKey, log?: (command: string) => void): Promise<KmsConfig> {
  const run = (argv: string[], hint?: string) => {
    log?.(formatArgv(argv));
    return capture(argv, { what: "creating the key", hint, quiet: true });
  };
  switch (k.provider) {
    case "aws": {
      const [createKey] = keyCommands(k);
      const arn = await run(createKey!, "check that you're logged in (`aws sso login`) and may call kms:CreateKey");
      if (!/^arn:aws[\w-]*:kms:/.test(arn)) throw new MiljoError(`aws kms create-key printed "${arn}", expected a key ARN`);
      // The alias is only a friendly name: the config uses the ARN.
      await run(keyCommands(k, arn)[1]!).catch((err: Error) => warn(`could not create the alias ${k.alias}: ${err.message.split("\n").at(-1)!.trim()}`));
      return { provider: "aws", key: arn, ...k.base };
    }
    case "gcp": {
      const [createRing, createKey] = keyCommands(k);
      // Fails when the ring already exists; anything else resurfaces when creating the key.
      await run(createRing!).catch(() => {});
      await run(createKey!, `is the Cloud KMS API enabled? gcloud services enable cloudkms.googleapis.com --project ${k.project}`);
      return { provider: "gcp", key: `projects/${k.project}/locations/${k.location}/keyRings/${k.keyRing}/cryptoKeys/${k.key}`, ...k.base };
    }
    case "azure": {
      const kid = await run(keyCommands(k)[0]!, "you need a role like Key Vault Crypto Officer on the vault to create keys");
      // Store the unversioned id so new key versions keep working; each env file records the version it used.
      const key = /^(https:\/\/[^/]+\/keys\/[^/]+)\/[^/]+$/.exec(kid)?.[1];
      if (!key) throw new MiljoError(`az keyvault key create printed "${kid}", expected a key identifier`);
      return { provider: "azure", key, ...k.base };
    }
    case "1password": {
      const item = JSON.parse(await run(keyCommands(k)[0]!, "sign in with `op signin`")) as { id: string; vault: { id: string } };
      // The reference ends up in a shell command: use the vault's id if its name has unusual characters.
      const vault = /^[\w .-]+$/.test(k.vault) ? k.vault : item.vault.id;
      return { provider: "command", keyCommand: `op read "op://${vault}/${item.id}/password"` };
    }
  }
}

/** What teammates need to use a key, as lines under "Your teammates need". */
export function accessHint(kms: KmsConfig): string[] {
  switch (kms.provider) {
    case "aws":
      return [`kms:Decrypt and kms:Encrypt on ${kms.key}`, dim("e.g. through an IAM policy or your IAM Identity Center permission set")];
    case "gcp": {
      const m = /^projects\/([^/]+)\/locations\/([^/]+)\/keyRings\/([^/]+)\/cryptoKeys\/([^/]+)$/.exec(kms.key);
      if (!m) return [`roles/cloudkms.cryptoKeyEncrypterDecrypter on ${kms.key}`];
      return [
        "roles/cloudkms.cryptoKeyEncrypterDecrypter on the key:",
        `gcloud kms keys add-iam-policy-binding ${m[4]} --keyring ${m[3]} --location ${m[2]} --project ${m[1]} \\`,
        `  --member group:<your-team@example.com> --role roles/cloudkms.cryptoKeyEncrypterDecrypter`,
      ];
    }
    case "azure": {
      const m = /^https:\/\/([^.]+)\.[^/]+\/keys\/([^/]+)/.exec(kms.key);
      if (!m) return [`the Key Vault Crypto User role on ${kms.key}`];
      return [
        "the Key Vault Crypto User role on the key:",
        `az role assignment create --role "Key Vault Crypto User" --assignee <user or group> \\`,
        `  --scope "$(az keyvault show --name ${m[1]} --query id -o tsv)/keys/${m[2]}"`,
        dim("(vaults using access policies instead: az keyvault set-policy --key-permissions get wrapKey unwrapKey)"),
      ];
    }
    case "command": {
      const vault = onePasswordVault(kms.keyCommand);
      return [vault ? `access to the "${vault}" vault in 1Password` : "whatever the key command needs to run"];
    }
  }
}

const onePasswordVault = (keyCommand?: string) => /^op read "op:\/\/([^/"]+)\//.exec(keyCommand ?? "")?.[1];

/** A dedicated key for one environment, created next to the project's key, or undefined if miljo can't create one. */
export function deriveNewKey(kms: KmsConfig, project: string, environment: string): NewKey | undefined {
  switch (kms.provider) {
    case "aws": {
      const { key, region: _, ...base } = kms;
      const region = /^arn:aws[\w-]*:kms:([a-z0-9-]+):/.exec(key)?.[1] ?? kms.region;
      if (!region) return undefined;
      const alias = `alias/miljo/${slug(project, /[^\w/-]/g)}/${slug(environment, /[^\w-]/g)}`;
      return { provider: "aws", region, alias, description: `miljo: ${project} ${environment} environment`, base };
    }
    case "gcp": {
      const { key, ...base } = kms;
      const m = /^projects\/([^/]+)\/locations\/([^/]+)\/keyRings\/([^/]+)\//.exec(key);
      if (!m) return undefined;
      return { provider: "gcp", project: m[1]!, location: m[2]!, keyRing: m[3]!, key: slug(`${project}-${environment}`, /[^\w-]/g).slice(0, 63), base };
    }
    case "azure": {
      const { key, ...base } = kms;
      const vault = /^https:\/\/([^.]+)\./.exec(key)?.[1];
      return vault ? { provider: "azure", vault, name: slug(`miljo-${project}-${environment}`, /[^0-9a-zA-Z-]/g), base } : undefined;
    }
    case "command": {
      const vault = onePasswordVault(kms.keyCommand);
      return vault ? { provider: "1password", vault, title: `miljo ${project} ${environment}` } : undefined;
    }
  }
}
