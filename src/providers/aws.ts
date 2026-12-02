import { createHash, createHmac } from "node:crypto";
import type { AwsKms } from "../config";
import { MiljoError } from "../errors";
import { capture } from "../shell";
import { requestJson } from "./http";
import type { Provider, WrapContext } from ".";

const LOGIN_HINT = "make sure the AWS CLI v2 is installed and you are logged in (e.g. `aws sso login`)";

/**
 * AWS KMS Encrypt/Decrypt over HTTPS with SigV4. Credentials come from the
 * standard AWS_* env vars (CI) or from `aws configure export-credentials`,
 * which supports SSO, profiles, assume-role, etc.
 */
export function awsProvider(cfg: AwsKms): Provider {
  const context = (ctx: WrapContext) => ({ "miljo-project": ctx.project, "miljo-environment": ctx.environment });
  return {
    async wrap(dataKey, ctx) {
      const out = await call(cfg, "Encrypt", { KeyId: cfg.key, Plaintext: dataKey.toString("base64"), EncryptionContext: context(ctx) });
      return { wrapped: out.CiphertextBlob };
    },
    async unwrap({ wrapped }, ctx) {
      const out = await call(cfg, "Decrypt", { KeyId: cfg.key, CiphertextBlob: wrapped, EncryptionContext: context(ctx) });
      return Buffer.from(out.Plaintext, "base64");
    },
  };
}

async function call(cfg: AwsKms, action: "Encrypt" | "Decrypt", body: object): Promise<any> {
  const env = process.env;
  const profile = cfg.profile ? ["--profile", cfg.profile] : [];
  const region =
    /^arn:aws[\w-]*:kms:([^:]+):/.exec(cfg.key)?.[1] ??
    cfg.region ??
    env.AWS_REGION ??
    env.AWS_DEFAULT_REGION ??
    (await capture(["aws", "configure", "get", "region", ...profile], { what: "aws region", quiet: true }).catch(() => ""));
  if (!region) throw new MiljoError("aws: could not determine the KMS region", 'use a full key ARN as "key", or set "region"');
  // The region ends up in the hostname, and may come from an env file's header.
  if (!/^[a-z0-9-]+$/.test(region)) throw new MiljoError(`aws: invalid region "${region}"`);

  let credentials: AwsCredentials;
  if (!cfg.profile && !cfg.credentialsCommand && env.AWS_ACCESS_KEY_ID && env.AWS_SECRET_ACCESS_KEY) {
    credentials = { accessKeyId: env.AWS_ACCESS_KEY_ID, secretAccessKey: env.AWS_SECRET_ACCESS_KEY, sessionToken: env.AWS_SESSION_TOKEN || undefined };
  } else {
    const command = cfg.credentialsCommand ?? ["aws", "configure", "export-credentials", "--format", "process", ...profile];
    const out = await capture(command, { what: "aws credentials", hint: LOGIN_HINT });
    let parsed: any;
    try {
      parsed = JSON.parse(out);
    } catch {}
    if (!parsed?.AccessKeyId || !parsed?.SecretAccessKey) {
      throw new MiljoError("aws credentials: expected credential_process JSON with AccessKeyId and SecretAccessKey", LOGIN_HINT);
    }
    credentials = { accessKeyId: parsed.AccessKeyId, secretAccessKey: parsed.SecretAccessKey, sessionToken: parsed.SessionToken };
  }

  const url = new URL(
    cfg.endpoint ?? env.AWS_ENDPOINT_URL_KMS ?? env.AWS_ENDPOINT_URL ?? `https://kms.${region}.amazonaws.com${region.startsWith("cn-") ? ".cn" : ""}/`,
  );
  const payload = JSON.stringify(body);
  const headers = signV4({
    method: "POST",
    url,
    headers: { "content-type": "application/x-amz-json-1.1", "x-amz-target": `TrentService.${action}` },
    body: payload,
    service: "kms",
    region,
    credentials,
  });
  return requestJson(url, { method: "POST", headers, body: payload }, `aws kms ${action}`, `check that your AWS identity has kms:${action} on ${cfg.key} (${LOGIN_HINT})`);
}

export interface AwsCredentials {
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string;
}

const sha256 = (data: string) => createHash("sha256").update(data, "utf8").digest("hex");
const hmac = (key: string | Buffer, data: string) => createHmac("sha256", key).update(data, "utf8").digest();
const rfc3986 = (s: string) => encodeURIComponent(s).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);

/** AWS Signature Version 4. Returns the headers to send; `host` is signed but left out, since fetch sets it. */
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
  const amzDate = (input.now ?? new Date()).toISOString().replace(/[:-]|\.\d{3}/g, "");
  const date = amzDate.slice(0, 8);

  const headers: Record<string, string> = { "x-amz-date": amzDate };
  for (const [name, value] of Object.entries(input.headers)) headers[name.toLowerCase()] = value.trim().replace(/\s+/g, " ");
  if (input.credentials.sessionToken) headers["x-amz-security-token"] = input.credentials.sessionToken;

  const signed: Record<string, string> = { ...headers, host: input.url.host };
  const names = Object.keys(signed).sort();
  const signedHeaders = names.join(";");
  const query = [...input.url.searchParams]
    .map(([k, v]) => `${rfc3986(k)}=${rfc3986(v)}`)
    .sort()
    .join("&");
  const canonicalRequest = [
    input.method.toUpperCase(),
    input.url.pathname || "/",
    query,
    names.map((n) => `${n}:${signed[n]}\n`).join(""),
    signedHeaders,
    sha256(input.body),
  ].join("\n");

  const scope = `${date}/${input.region}/${input.service}/aws4_request`;
  const stringToSign = ["AWS4-HMAC-SHA256", amzDate, scope, sha256(canonicalRequest)].join("\n");
  let key = hmac(`AWS4${input.credentials.secretAccessKey}`, date);
  for (const part of [input.region, input.service, "aws4_request"]) key = hmac(key, part);
  const signature = createHmac("sha256", key).update(stringToSign, "utf8").digest("hex");

  headers.authorization = `AWS4-HMAC-SHA256 Credential=${input.credentials.accessKeyId}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;
  return headers;
}
