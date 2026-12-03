import { createHash, createHmac } from "node:crypto";
import type { AwsKms, Context } from "../config";
import { MiljoError } from "../errors";
import { capture } from "../shell";
import { requestJson, type Provider } from ".";

const LOGIN_HINT = "make sure the AWS CLI v2 is installed and you are logged in (e.g. `aws sso login`)";

/**
 * AWS KMS Encrypt/Decrypt over HTTPS with SigV4. Credentials come from the
 * standard AWS_* env vars (CI) or from `aws configure export-credentials`,
 * which supports SSO, profiles, assume-role, etc.
 */
export function awsProvider(cfg: AwsKms): Provider {
  const region = /^arn:aws[\w-]*:kms:([^:]+):/.exec(cfg.key)?.[1] ?? cfg.region ?? process.env.AWS_REGION ?? process.env.AWS_DEFAULT_REGION;
  if (!region) throw new MiljoError("aws: could not determine the KMS region", 'use a full key ARN as "key", or set "region"');
  // The region ends up in the hostname, and may come from an env file's header.
  if (!/^[a-z0-9-]+$/.test(region)) throw new MiljoError(`aws: invalid region "${region}"`);
  const url = new URL(cfg.endpoint ?? process.env.AWS_ENDPOINT_URL_KMS ?? `https://kms.${region}.amazonaws.com${region.startsWith("cn-") ? ".cn" : ""}/`);

  async function call(action: "Encrypt" | "Decrypt", ctx: Context, body: object) {
    const payload = JSON.stringify({ KeyId: cfg.key, EncryptionContext: { "miljo-project": ctx.project, "miljo-environment": ctx.environment }, ...body });
    const headers = signV4({
      method: "POST",
      url,
      headers: { "content-type": "application/x-amz-json-1.1", "x-amz-target": `TrentService.${action}` },
      body: payload,
      service: "kms",
      region: region!,
      credentials: await credentials(cfg),
    });
    return requestJson(url, { method: "POST", headers, body: payload }, `aws kms ${action}`, `check that your AWS identity has kms:${action} on ${cfg.key} (${LOGIN_HINT})`);
  }

  return {
    async wrap(dataKey, ctx) {
      return { wrapped: (await call("Encrypt", ctx, { Plaintext: dataKey.toString("base64") })).CiphertextBlob };
    },
    async unwrap({ wrapped }, ctx) {
      return Buffer.from((await call("Decrypt", ctx, { CiphertextBlob: wrapped })).Plaintext, "base64");
    },
  };
}

interface AwsCredentials {
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string;
}

async function credentials(cfg: AwsKms): Promise<AwsCredentials> {
  const env = process.env;
  if (!cfg.profile && !cfg.credentialsCommand && env.AWS_ACCESS_KEY_ID && env.AWS_SECRET_ACCESS_KEY) {
    return { accessKeyId: env.AWS_ACCESS_KEY_ID, secretAccessKey: env.AWS_SECRET_ACCESS_KEY, sessionToken: env.AWS_SESSION_TOKEN || undefined };
  }
  const command = cfg.credentialsCommand ?? ["aws", "configure", "export-credentials", "--format", "process", ...(cfg.profile ? ["--profile", cfg.profile] : [])];
  const out = await capture(command, { what: "aws credentials", hint: LOGIN_HINT });
  let parsed: any;
  try {
    parsed = JSON.parse(out);
  } catch {}
  if (!parsed?.AccessKeyId || !parsed?.SecretAccessKey) {
    throw new MiljoError("aws credentials: expected credential_process JSON with AccessKeyId and SecretAccessKey", LOGIN_HINT);
  }
  return { accessKeyId: parsed.AccessKeyId, secretAccessKey: parsed.SecretAccessKey, sessionToken: parsed.SessionToken };
}

/** AWS Signature Version 4, for requests without a query string. Returns the headers to send; `host` is signed but left out, since fetch sets it. */
export function signV4(input: {
  method: string;
  url: URL;
  headers: Record<string, string>;
  body: string;
  service: string;
  region: string;
  credentials: AwsCredentials;
  now?: Date;
}): Record<string, string> {
  const sha256 = (data: string) => createHash("sha256").update(data).digest("hex");
  const hmac = (key: string | Buffer, data: string) => createHmac("sha256", key).update(data).digest();
  const amzDate = (input.now ?? new Date()).toISOString().replace(/[:-]|\.\d{3}/g, "");
  const date = amzDate.slice(0, 8);

  const headers: Record<string, string> = { "x-amz-date": amzDate };
  for (const [name, value] of Object.entries(input.headers)) headers[name.toLowerCase()] = value.trim().replace(/\s+/g, " ");
  if (input.credentials.sessionToken) headers["x-amz-security-token"] = input.credentials.sessionToken;

  const signed: Record<string, string> = { ...headers, host: input.url.host };
  const names = Object.keys(signed).sort();
  const canonicalRequest = [input.method, input.url.pathname, "", names.map((n) => `${n}:${signed[n]}\n`).join(""), names.join(";"), sha256(input.body)].join("\n");

  const scope = `${date}/${input.region}/${input.service}/aws4_request`;
  const stringToSign = ["AWS4-HMAC-SHA256", amzDate, scope, sha256(canonicalRequest)].join("\n");
  let key = hmac(`AWS4${input.credentials.secretAccessKey}`, date);
  for (const part of [input.region, input.service, "aws4_request"]) key = hmac(key, part);
  const signature = hmac(key, stringToSign).toString("hex");

  headers.authorization = `AWS4-HMAC-SHA256 Credential=${input.credentials.accessKeyId}/${scope}, SignedHeaders=${names.join(";")}, Signature=${signature}`;
  return headers;
}
