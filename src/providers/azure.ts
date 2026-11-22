import type { AzureKms } from "../config";
import { MiljoError } from "../errors";
import { capture } from "../shell";
import { requestJson } from "./http";
import type { Provider } from "./types";

const API_VERSION = "7.4";
const ALG = "RSA-OAEP-256";
const LOGIN_HINT = "make sure the Azure CLI is installed and you are logged in (`az login`)";
/** Hosts we will send an Azure token to when the key comes from an env file rather than miljo.json. */
const KNOWN_SUFFIXES = [".vault.azure.net", ".vault.azure.cn", ".vault.usgovcloudapi.net", ".managedhsm.azure.net"];

interface KeyRef {
  origin: string;
  name: string;
  version?: string;
}

function parseKey(id: string): KeyRef {
  let url: URL;
  try {
    url = new URL(id);
  } catch {
    throw new MiljoError(`azure: "key" must be a key identifier like https://<vault>.vault.azure.net/keys/<name>, got "${id}"`);
  }
  const m = /^\/keys\/([\w-]+)(?:\/([\w-]+))?\/?$/.exec(url.pathname);
  if (!m) throw new MiljoError(`azure: "key" must be a key identifier like https://<vault>.vault.azure.net/keys/<name>, got "${id}"`);
  return { origin: url.origin, name: m[1]!, version: m[2] };
}

const keyUrl = (k: KeyRef) => `${k.origin}/keys/${k.name}${k.version ? `/${k.version}` : ""}`;

/**
 * Azure Key Vault wrapKey/unwrapKey (RSA-OAEP-256) over REST. The versioned
 * key id used to wrap is stored so the env keeps working after key rotation.
 */
export function azureProvider(cfg: AzureKms, opts: { untrustedKey?: boolean } = {}): Provider {
  const key = parseKey(cfg.key);
  if (opts.untrustedKey && !KNOWN_SUFFIXES.some((s) => new URL(key.origin).hostname.endsWith(s))) {
    throw new MiljoError(`azure: refusing to use unrecognised key vault host ${key.origin}`);
  }

  async function call(path: string, method: string, body: object | undefined, operation: "get" | "wrapKey" | "unwrapKey") {
    const token = await accessToken(cfg, key);
    const url = new URL(`${path}${path.includes("?") ? "&" : "?"}api-version=${API_VERSION}`);
    return requestJson(
      url,
      {
        method,
        headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
        body: body ? JSON.stringify(body) : undefined,
      },
      `azure key vault ${operation}`,
      `check that you have the ${operation} key permission on ${cfg.key}`,
    );
  }

  return {
    async wrap(dataKey) {
      let kid = key.version ? keyUrl(key) : undefined;
      if (!kid) {
        const meta = await call(keyUrl(key), "GET", undefined, "get");
        kid = meta?.key?.kid;
        if (typeof kid !== "string") throw new MiljoError("azure key vault: could not resolve the current key version");
      }
      const out = await call(`${kid}/wrapkey`, "POST", { alg: ALG, value: dataKey.toString("base64url") }, "wrapKey");
      if (typeof out.value !== "string") throw new MiljoError("azure key vault wrapKey: response had no value");
      return { wrapped: out.value, keyVersion: typeof out.kid === "string" ? out.kid : kid };
    },
    async unwrap({ wrapped, keyVersion }) {
      let target = key;
      if (keyVersion) {
        // The versioned id comes from the env file: only accept it for the configured vault + key.
        const ref = parseKey(keyVersion);
        if (ref.origin !== key.origin || ref.name !== key.name) {
          throw new MiljoError(`azure: env file key ${keyVersion} does not match the configured key ${cfg.key}`);
        }
        target = ref;
      }
      const out = await call(`${keyUrl(target)}/unwrapkey`, "POST", { alg: ALG, value: wrapped }, "unwrapKey");
      if (typeof out.value !== "string") throw new MiljoError("azure key vault unwrapKey: response had no value");
      return Buffer.from(out.value, "base64url");
    },
  };
}

async function accessToken(cfg: AzureKms, key: KeyRef): Promise<string> {
  // https://myvault.vault.azure.net -> https://vault.azure.net (also works for sovereign clouds and managed HSM)
  const resource = `https://${new URL(key.origin).hostname.split(".").slice(1).join(".")}`;
  const command = cfg.tokenCommand ?? ["az", "account", "get-access-token", "--resource", resource, "--query", "accessToken", "-o", "tsv"];
  return capture(command, { what: "azure access token", hint: LOGIN_HINT, required: true });
}
