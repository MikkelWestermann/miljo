import type { GcpKms } from "../config";
import { wrapAad } from "../crypto";
import { MiljoError } from "../errors";
import { capture } from "../shell";
import { requestJson } from "./http";
import type { Provider } from ".";

/** Google Cloud KMS symmetric encrypt/decrypt over REST, authenticated with your gcloud login. */
export function gcpProvider(cfg: GcpKms): Provider {
  if (!/^projects\/[^/]+\/locations\/[^/]+\/keyRings\/[^/]+\/cryptoKeys\/[^/]+$/.test(cfg.key)) {
    throw new MiljoError(`gcp: "key" must look like projects/<project>/locations/<location>/keyRings/<ring>/cryptoKeys/<key>, got "${cfg.key}"`);
  }

  async function post(method: "encrypt" | "decrypt", body: object) {
    const token =
      !cfg.tokenCommand && process.env.GOOGLE_OAUTH_ACCESS_TOKEN
        ? process.env.GOOGLE_OAUTH_ACCESS_TOKEN
        : await capture(cfg.tokenCommand ?? ["gcloud", "auth", "print-access-token"], {
            what: "gcp access token",
            hint: "make sure gcloud is installed and you are logged in (`gcloud auth login`)",
            required: true,
          });
    return requestJson(
      new URL(`${(cfg.endpoint ?? "https://cloudkms.googleapis.com").replace(/\/+$/, "")}/v1/${cfg.key}:${method}`),
      { method: "POST", headers: { authorization: `Bearer ${token}`, "content-type": "application/json" }, body: JSON.stringify(body) },
      `gcp kms ${method}`,
      `check that you have roles/cloudkms.cryptoKey${method === "encrypt" ? "Encrypter" : "Decrypter"} on ${cfg.key}`,
    );
  }

  return {
    async wrap(dataKey, ctx) {
      const out = await post("encrypt", { plaintext: dataKey.toString("base64"), additionalAuthenticatedData: Buffer.from(wrapAad(ctx)).toString("base64") });
      return { wrapped: out.ciphertext };
    },
    async unwrap({ wrapped }, ctx) {
      const out = await post("decrypt", { ciphertext: wrapped, additionalAuthenticatedData: Buffer.from(wrapAad(ctx)).toString("base64") });
      return Buffer.from(out.plaintext, "base64");
    },
  };
}
