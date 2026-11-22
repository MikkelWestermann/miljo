import type { GcpKms } from "../config";
import { MiljoError } from "../errors";
import { capture } from "../shell";
import { requestJson } from "./http";
import { wrapAad, type Provider } from "./types";

const KEY_RE = /^projects\/[^/]+\/locations\/[^/]+\/keyRings\/[^/]+\/cryptoKeys\/[^/]+$/;
const LOGIN_HINT = "make sure gcloud is installed and you are logged in (`gcloud auth login`)";

/** Google Cloud KMS symmetric encrypt/decrypt over REST, authenticated with your gcloud login. */
export function gcpProvider(cfg: GcpKms): Provider {
  if (!KEY_RE.test(cfg.key)) {
    throw new MiljoError(
      `gcp: "key" must look like projects/<project>/locations/<location>/keyRings/<ring>/cryptoKeys/<key>, got "${cfg.key}"`,
    );
  }
  const base = (cfg.endpoint ?? "https://cloudkms.googleapis.com").replace(/\/+$/, "");

  async function post(method: "encrypt" | "decrypt", body: object) {
    const token = await accessToken(cfg);
    const hint = `check that you have roles/cloudkms.cryptoKey${method === "encrypt" ? "Encrypter" : "Decrypter"} on ${cfg.key}`;
    return requestJson(
      new URL(`${base}/v1/${cfg.key}:${method}`),
      { method: "POST", headers: { authorization: `Bearer ${token}`, "content-type": "application/json" }, body: JSON.stringify(body) },
      `gcp kms ${method}`,
      hint,
    );
  }

  return {
    async wrap(dataKey, ctx) {
      const out = await post("encrypt", {
        plaintext: dataKey.toString("base64"),
        additionalAuthenticatedData: Buffer.from(wrapAad(ctx)).toString("base64"),
      });
      if (typeof out.ciphertext !== "string") throw new MiljoError("gcp kms encrypt: response had no ciphertext");
      return { wrapped: out.ciphertext };
    },
    async unwrap({ wrapped }, ctx) {
      const out = await post("decrypt", {
        ciphertext: wrapped,
        additionalAuthenticatedData: Buffer.from(wrapAad(ctx)).toString("base64"),
      });
      if (typeof out.plaintext !== "string") throw new MiljoError("gcp kms decrypt: response had no plaintext");
      return Buffer.from(out.plaintext, "base64");
    },
  };
}

async function accessToken(cfg: GcpKms): Promise<string> {
  if (!cfg.tokenCommand && process.env.GOOGLE_OAUTH_ACCESS_TOKEN) return process.env.GOOGLE_OAUTH_ACCESS_TOKEN;
  return capture(cfg.tokenCommand ?? ["gcloud", "auth", "print-access-token"], { what: "gcp access token", hint: LOGIN_HINT, required: true });
}
