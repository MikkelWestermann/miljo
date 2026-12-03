import type { GcpKms } from "../config";
import { wrapAad } from "../crypto";
import { MiljoError } from "../errors";
import { capture } from "../shell";
import { requestJson, type Provider } from ".";

/** Google Cloud KMS symmetric encrypt/decrypt over REST, authenticated with your gcloud login. */
export function gcpProvider(cfg: GcpKms): Provider {
  // The key goes into the request path, and may come from an env file's header.
  if (!/^projects\/[^/]+\/locations\/[^/]+\/keyRings\/[^/]+\/cryptoKeys\/[^/]+$/.test(cfg.key)) {
    throw new MiljoError(`gcp: "key" must look like projects/<project>/locations/<location>/keyRings/<ring>/cryptoKeys/<key>, got "${cfg.key}"`);
  }

  async function call(method: "encrypt" | "decrypt", body: object) {
    const token =
      !cfg.tokenCommand && process.env.GOOGLE_OAUTH_ACCESS_TOKEN
        ? process.env.GOOGLE_OAUTH_ACCESS_TOKEN
        : await capture(cfg.tokenCommand ?? ["gcloud", "auth", "print-access-token"], {
            what: "gcp access token",
            hint: "make sure gcloud is installed and you are logged in (`gcloud auth login`)",
            required: true,
          });
    return requestJson(
      new URL(`${cfg.endpoint ?? "https://cloudkms.googleapis.com"}/v1/${cfg.key}:${method}`),
      { method: "POST", headers: { authorization: `Bearer ${token}`, "content-type": "application/json" }, body: JSON.stringify(body) },
      `gcp kms ${method}`,
      `check that you have roles/cloudkms.cryptoKey${method === "encrypt" ? "Encrypter" : "Decrypter"} on ${cfg.key}`,
    );
  }

  return {
    async wrap(dataKey, ctx) {
      const out = await call("encrypt", { plaintext: dataKey.toString("base64"), additionalAuthenticatedData: Buffer.from(wrapAad(ctx)).toString("base64") });
      return { wrapped: out.ciphertext };
    },
    async unwrap({ wrapped }, ctx) {
      const out = await call("decrypt", { ciphertext: wrapped, additionalAuthenticatedData: Buffer.from(wrapAad(ctx)).toString("base64") });
      return Buffer.from(out.plaintext, "base64");
    },
  };
}
