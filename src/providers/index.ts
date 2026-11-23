import type { KmsConfig } from "../config";
import { awsProvider } from "./aws";
import { azureProvider } from "./azure";
import { commandProvider } from "./command";
import { gcpProvider } from "./gcp";
import type { Provider } from "./types";

export type { Provider, WrapContext, WrappedKey } from "./types";

/**
 * Which key an env file is sealed with, recorded in the file. Deliberately
 * excludes commands and endpoints: those only ever come from miljo.json.
 */
export type KmsIdentity =
  | { provider: "aws"; key: string; region?: string }
  | { provider: "gcp"; key: string }
  | { provider: "azure"; key: string }
  | { provider: "command" };

export function kmsIdentity(kms: KmsConfig): KmsIdentity {
  switch (kms.provider) {
    case "aws":
      return kms.region && !kms.key.startsWith("arn:")
        ? { provider: "aws", key: kms.key, region: kms.region }
        : { provider: "aws", key: kms.key };
    case "gcp":
    case "azure":
      return { provider: kms.provider, key: kms.key };
    case "command":
      return { provider: "command" };
  }
}

export function sameIdentity(a: KmsIdentity, b: KmsIdentity): boolean {
  return JSON.stringify(a) === JSON.stringify(b);
}

const IDENTITY_FIELDS: Record<KmsIdentity["provider"], string[]> = {
  aws: ["provider", "key", "region"],
  gcp: ["provider", "key"],
  azure: ["provider", "key"],
  command: ["provider"],
};

/**
 * Validate a key identity read from an env file. Env files are untrusted
 * input: anything beyond the identity (commands, endpoints, profiles) is
 * rejected rather than ignored, so a tampered header fails loudly.
 */
export function parseIdentity(raw: unknown): { identity: KmsIdentity } | { problem: string } {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return { problem: '"kms" must be an object' };
  const r = raw as Record<string, unknown>;
  const provider = r.provider as KmsIdentity["provider"];
  if (typeof provider !== "string" || !Object.hasOwn(IDENTITY_FIELDS, provider)) return { problem: `unknown provider ${JSON.stringify(r.provider)}` };
  const allowed = IDENTITY_FIELDS[provider];
  for (const [field, value] of Object.entries(r)) {
    if (!allowed.includes(field)) return { problem: `unexpected field "kms.${field}" (commands and endpoints only come from miljo.json)` };
    if (typeof value !== "string" || !value) return { problem: `"kms.${field}" must be a non-empty string` };
  }
  if (provider !== "command" && !r.key) return { problem: `"kms.key" is required for provider "${provider}"` };
  // Rebuild in canonical field order so sameIdentity's comparison is stable.
  switch (provider) {
    case "aws":
      return { identity: { provider, key: r.key as string, ...(r.region ? { region: r.region as string } : {}) } };
    case "gcp":
    case "azure":
      return { identity: { provider, key: r.key as string } };
    case "command":
      return { identity: { provider } };
  }
}

/**
 * Config for unlocking a file sealed with a key other than the configured one
 * (e.g. before `mlj rotate`). Only the key's identity comes from the file;
 * credentials commands, profiles and endpoints are taken from the trusted
 * miljo.json config, and only when it uses the same provider.
 */
export function configFromIdentity(identity: KmsIdentity, trusted: KmsConfig): KmsConfig {
  switch (identity.provider) {
    case "aws": {
      const t = trusted.provider === "aws" ? trusted : undefined;
      return {
        ...identity,
        ...(t?.profile ? { profile: t.profile } : {}),
        ...(t?.credentialsCommand ? { credentialsCommand: t.credentialsCommand } : {}),
        ...(t?.endpoint ? { endpoint: t.endpoint } : {}),
      };
    }
    case "gcp": {
      const t = trusted.provider === "gcp" ? trusted : undefined;
      return { ...identity, ...(t?.tokenCommand ? { tokenCommand: t.tokenCommand } : {}), ...(t?.endpoint ? { endpoint: t.endpoint } : {}) };
    }
    case "azure": {
      const t = trusted.provider === "azure" ? trusted : undefined;
      return { ...identity, ...(t?.tokenCommand ? { tokenCommand: t.tokenCommand } : {}) };
    }
    case "command":
      // Commands are never taken from an env file; callers refuse this case.
      throw new Error("configFromIdentity: command identities can't be unlocked from the file");
  }
}

export function describeKms(kms: KmsIdentity | KmsConfig): string {
  if (kms.provider !== "command") return `${kms.provider} ${kms.key}`;
  const { keyCommand, wrapCommand } = kms as { keyCommand?: string; wrapCommand?: string };
  const command = keyCommand ?? wrapCommand;
  return command ? `command \`${command}\`` : "custom command";
}

/**
 * @param untrusted the config comes from an env file rather than miljo.json
 *   (used to unlock a file sealed with a previous key, e.g. during `mlj rotate`).
 */
export function createProvider(kms: KmsConfig, opts: { untrusted?: boolean } = {}): Provider {
  switch (kms.provider) {
    case "aws":
      return awsProvider(kms);
    case "gcp":
      return gcpProvider(kms);
    case "azure":
      return azureProvider(kms, { untrustedKey: opts.untrusted });
    case "command":
      return commandProvider(kms);
  }
}
