import type { AzureKms } from "../config";
import { MiljoError } from "../errors";
import { capture } from "../shell";
import { requestJson } from "./http";
import type { Provider } from ".";

const ALG = "RSA-OAEP-256";
/** Hosts an Azure token may be sent to when the key comes from an env file rather than miljo.json. */
const KNOWN_SUFFIXES = [".vault.azure.net", ".vault.azure.cn", ".vault.usgovcloudapi.net", ".managedhsm.azure.net"];

function parseKey(id: string): { origin: string; name: string; version?: string } {
  const m = /^(https?:\/\/[^/]+)\/keys\/([\w-]+)(?:\/([\w-]+))?\/?$/.exec(id);
  if (!m) throw new MiljoError(`azure: "key" must be a key identifier like https://<vault>.vault.azure.net/keys/<name>, got "${id}"`);
  return { origin: m[1]!, name: m[2]!, version: m[3] };
}

/**
 * Azure Key Vault wrapKey/unwrapKey (RSA-OAEP-256) over REST. The versioned
 * key id used to wrap is stored so the env keeps working after key rotation.
 */
export function azureProvider(cfg: AzureKms, untrusted: boolean): Provider {
  const key = parseKey(cfg.key);
  const host = new URL(key.origin).hostname;
  if (untrusted && !KNOWN_SUFFIXES.some((s) => host.endsWith(s))) {
    throw new MiljoError(`azure: refusing to use unrecognised key vault host ${key.origin}`);
  }
  const keyUrl = `${key.origin}/keys/${key.name}`;

  async function call(url: string, operation: string, body?: object) {
    // https://myvault.vault.azure.net -> https://vault.azure.net (also works for sovereign clouds and managed HSM)
    const resource = `https://${host.split(".").slice(1).join(".")}`;
    const token = await capture(cfg.tokenCommand ?? ["az", "account", "get-access-token", "--resource", resource, "--query", "accessToken", "-o", "tsv"], {
      what: "azure access token",
      hint: "make sure the Azure CLI is installed and you are logged in (`az login`)",
      required: true,
    });
    return requestJson(
      new URL(`${url}?api-version=7.4`),
      { method: body ? "POST" : "GET", headers: { authorization: `Bearer ${token}`, "content-type": "application/json" }, body: body && JSON.stringify(body) },
      `azure key vault ${operation}`,
      `check that you have the ${operation} key permission on ${cfg.key}`,
    );
  }

  return {
    async wrap(dataKey) {
      const kid = key.version ? `${keyUrl}/${key.version}` : (await call(keyUrl, "get")).key.kid;
      const out = await call(`${kid}/wrapkey`, "wrapKey", { alg: ALG, value: dataKey.toString("base64url") });
      return { wrapped: out.value, keyVersion: out.kid };
    },
    async unwrap({ wrapped, keyVersion }) {
      // The versioned id comes from the env file: only accept it for the configured vault and key.
      const target = keyVersion ? parseKey(keyVersion) : key;
      if (target.origin !== key.origin || target.name !== key.name) {
        throw new MiljoError(`azure: env file key ${keyVersion} does not match the configured key ${cfg.key}`);
      }
      const out = await call(`${keyUrl}${target.version ? `/${target.version}` : ""}/unwrapkey`, "unwrapKey", { alg: ALG, value: wrapped });
      return Buffer.from(out.value, "base64url");
    },
  };
}
