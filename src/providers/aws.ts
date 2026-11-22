import type { AwsKms } from "../config";
import { MiljoError } from "../errors";
import { capture } from "../shell";
import { requestJson } from "./http";
import { signV4, type AwsCredentials } from "./sigv4";
import type { Provider, WrapContext } from "./types";

const LOGIN_HINT = "make sure the AWS CLI v2 is installed and you are logged in (e.g. `aws sso login`)";

/**
 * AWS KMS Encrypt/Decrypt over HTTPS with SigV4. Credentials come from the
 * standard AWS_* env vars (CI) or from `aws configure export-credentials`,
 * which supports SSO, profiles, assume-role, etc.
 */
export function awsProvider(cfg: AwsKms): Provider {
  return {
    async wrap(dataKey, ctx) {
      const out = await call(cfg, "Encrypt", {
        KeyId: cfg.key,
        Plaintext: dataKey.toString("base64"),
        EncryptionContext: encryptionContext(ctx),
      });
      if (typeof out.CiphertextBlob !== "string") throw new MiljoError("aws kms Encrypt: response had no CiphertextBlob");
      return { wrapped: out.CiphertextBlob };
    },
    async unwrap({ wrapped }, ctx) {
      const out = await call(cfg, "Decrypt", {
        KeyId: cfg.key,
        CiphertextBlob: wrapped,
        EncryptionContext: encryptionContext(ctx),
      });
      if (typeof out.Plaintext !== "string") throw new MiljoError("aws kms Decrypt: response had no Plaintext");
      return Buffer.from(out.Plaintext, "base64");
    },
  };
}

function encryptionContext(ctx: WrapContext) {
  return { "miljo-project": ctx.project, "miljo-environment": ctx.environment };
}

async function call(cfg: AwsKms, action: "Encrypt" | "Decrypt", body: object): Promise<any> {
  const [region, credentials] = await Promise.all([resolveRegion(cfg), resolveCredentials(cfg)]);
  const env = process.env;
  const endpoint =
    cfg.endpoint ??
    env.AWS_ENDPOINT_URL_KMS ??
    env.AWS_ENDPOINT_URL ??
    `https://kms.${region}.${region.startsWith("cn-") ? "amazonaws.com.cn" : "amazonaws.com"}/`;
  const url = new URL(endpoint);
  const payload = JSON.stringify(body);
  const { host: _host, ...headers } = signV4({
    method: "POST",
    url,
    headers: { "content-type": "application/x-amz-json-1.1", "x-amz-target": `TrentService.${action}` },
    body: payload,
    service: "kms",
    region,
    credentials,
  });
  return requestJson(
    url,
    { method: "POST", headers, body: payload }, `aws kms ${action}`,
    `check that your AWS identity has kms:${action} on ${cfg.key} (${LOGIN_HINT})`,
  );
}

async function resolveRegion(cfg: AwsKms): Promise<string> {
  const fromArn = /^arn:aws[\w-]*:kms:([^:]+):/.exec(cfg.key)?.[1];
  const region =
    fromArn ??
    cfg.region ??
    process.env.AWS_REGION ??
    process.env.AWS_DEFAULT_REGION ??
    (await capture(["aws", "configure", "get", "region", ...profileArgs(cfg)], { what: "aws region", quiet: true }).catch(() => ""));
  if (!region) throw new MiljoError("aws: could not determine the KMS region", 'use a full key ARN as "key", or set "region"');
  if (!/^[a-z0-9-]+$/.test(region)) throw new MiljoError(`aws: invalid region "${region}"`);
  return region;
}

function profileArgs(cfg: AwsKms): string[] {
  return cfg.profile ? ["--profile", cfg.profile] : [];
}

async function resolveCredentials(cfg: AwsKms): Promise<AwsCredentials> {
  const env = process.env;
  if (!cfg.profile && !cfg.credentialsCommand && env.AWS_ACCESS_KEY_ID && env.AWS_SECRET_ACCESS_KEY) {
    return {
      accessKeyId: env.AWS_ACCESS_KEY_ID,
      secretAccessKey: env.AWS_SECRET_ACCESS_KEY,
      sessionToken: env.AWS_SESSION_TOKEN || undefined,
    };
  }
  const command = cfg.credentialsCommand ?? ["aws", "configure", "export-credentials", "--format", "process", ...profileArgs(cfg)];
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
