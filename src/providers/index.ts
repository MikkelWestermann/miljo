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
