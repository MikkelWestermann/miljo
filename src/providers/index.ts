import type { CommandKms, Context, KmsConfig } from "../config";
import { MiljoError } from "../errors";
import { awsProvider } from "./aws";
import { azureProvider } from "./azure";
import { commandProvider, onePasswordProvider } from "./command";
import { gcpProvider } from "./gcp";

interface WrappedKey {
  /** Opaque, provider-specific string stored in the env file. */
  wrapped: string;
  /** Exact key version used to wrap, when the provider needs it to unwrap (Azure). */
  keyVersion?: string;
}

/** A KMS only has to do one thing for miljo: wrap and unwrap a 32-byte data key. */
export interface Provider {
  wrap(dataKey: Buffer, ctx: Context): Promise<WrappedKey>;
  unwrap(key: WrappedKey, ctx: Context): Promise<Buffer>;
}

/** Which key an env file is sealed with, recorded in its header. Never commands or endpoints: those come from you, not from a file. */
export interface KmsIdentity {
  provider: KmsConfig["provider"];
  key?: string;
  /** Only for an AWS key that isn't given as an ARN (which names its region). */
  region?: string;
}

export function kmsIdentity(kms: KmsConfig): KmsIdentity {
  if (kms.provider === "command") return { provider: "command" };
  const region = kms.provider === "aws" && !kms.key.startsWith("arn:") ? kms.region : undefined;
  return { provider: kms.provider, key: kms.key, region };
}

export function describeKms(kms: KmsIdentity | KmsConfig): string {
  if (kms.provider !== "command") return `${kms.provider} ${kms.key}`;
  const command = (kms as CommandKms).keyCommand ?? (kms as CommandKms).wrapCommand;
  return command ? `command \`${command}\`` : "custom command";
}

/** `untrusted`: the key comes from an env file's header rather than from you (flags, variables, miljo.json). */
export function createProvider(kms: KmsConfig, untrusted = false): Provider {
  switch (kms.provider) {
    case "aws":
      return awsProvider(kms);
    case "gcp":
      return gcpProvider(kms);
    case "azure":
      return azureProvider(kms, untrusted);
    case "1password":
      return onePasswordProvider(kms);
    case "command":
      return commandProvider(kms);
  }
}

/** A KMS API call. Fails with the provider's own error message. */
export async function requestJson(url: URL, init: RequestInit, what: string, hint?: string): Promise<any> {
  // Plain http only for local emulators and tests: credentials never go over http otherwise.
  if (url.protocol !== "https:" && !(url.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname))) {
    throw new MiljoError(`${what}: refusing to send credentials to ${url.origin} (https required)`);
  }
  let res: Response;
  try {
    res = await fetch(url, init);
  } catch (err) {
    throw new MiljoError(`${what}: request to ${url.host} failed: ${(err as Error).message}`, hint);
  }
  const text = await res.text();
  let json: any;
  try {
    json = JSON.parse(text);
  } catch {}
  if (!res.ok) {
    const type: string | undefined = json?.__type?.split("#").pop() ?? json?.error?.code ?? json?.error?.status;
    const message: string = json?.error?.message ?? json?.message ?? json?.Message ?? text.slice(0, 300);
    throw new MiljoError(`${what}: ${res.status}${type ? ` ${type}` : ""}: ${message}`, hint);
  }
  if (json === undefined) throw new MiljoError(`${what}: unexpected non-JSON response from ${url.host}`);
  return json;
}
