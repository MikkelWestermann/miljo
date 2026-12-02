import { createCipheriv, createDecipheriv, createHmac, hkdfSync, randomBytes, scryptSync } from "node:crypto";

const NONCE_BYTES = 12;
const TAG_BYTES = 16;

/** AES-256-GCM. Output layout: nonce (12) | ciphertext | tag (16). */
export function seal(key: Buffer, plaintext: Buffer | string, aad: string): Buffer {
  const nonce = randomBytes(NONCE_BYTES);
  const cipher = createCipheriv("aes-256-gcm", key, nonce);
  cipher.setAAD(Buffer.from(aad, "utf8"));
  const body = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return Buffer.concat([nonce, body, cipher.getAuthTag()]);
}

/** Inverse of {@link seal}. Throws if the data or associated data was altered. */
export function open(key: Buffer, blob: Buffer, aad: string): Buffer {
  if (blob.length < NONCE_BYTES + TAG_BYTES) throw new Error("ciphertext too short");
  const decipher = createDecipheriv("aes-256-gcm", key, blob.subarray(0, NONCE_BYTES));
  decipher.setAAD(Buffer.from(aad, "utf8"));
  decipher.setAuthTag(blob.subarray(blob.length - TAG_BYTES));
  return Buffer.concat([decipher.update(blob.subarray(NONCE_BYTES, blob.length - TAG_BYTES)), decipher.final()]);
}

/**
 * Short public fingerprint of a data key (HMAC, so it reveals nothing about
 * the key). Lets miljo name values that were sealed under a different data
 * key, e.g. after a merge where one branch ran `mlj rotate`.
 */
export function keyId(key: Buffer): string {
  return createHmac("sha256", key).update("miljo/v1/key-id").digest("hex").slice(0, 8);
}

/**
 * Derive a key-encryption key from a secret that may be human-chosen. The
 * salt and sealed data key sit in git, so scrypt (32 MiB, roughly 100-250 ms)
 * makes offline guessing expensive.
 */
export function deriveKey(secret: string, salt: Buffer, info: string): Buffer {
  const stretched = scryptSync(secret, salt, 32, { N: 2 ** 15, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
  return Buffer.from(hkdfSync("sha256", stretched, salt, info, 32));
}

/** Associated data binding a wrapped data key to its project and environment. */
export function wrapAad(ctx: { project: string; environment: string }): string {
  return JSON.stringify(["miljo/v1/key", ctx.project, ctx.environment]);
}
