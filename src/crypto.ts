import { createCipheriv, createDecipheriv, createHmac, randomBytes } from "node:crypto";
import type { Context } from "./config";

/** AES-256-GCM. Output layout: nonce (12) | ciphertext | tag (16). */
export function seal(key: Buffer, plaintext: Buffer | string, aad: string): Buffer {
  const nonce = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, nonce);
  cipher.setAAD(Buffer.from(aad));
  const body = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return Buffer.concat([nonce, body, cipher.getAuthTag()]);
}

/** Inverse of {@link seal}. Throws if the data or associated data was altered. */
export function open(key: Buffer, blob: Buffer, aad: string): Buffer {
  const decipher = createDecipheriv("aes-256-gcm", key, blob.subarray(0, 12), { authTagLength: 16 });
  decipher.setAAD(Buffer.from(aad));
  decipher.setAuthTag(blob.subarray(-16));
  return Buffer.concat([decipher.update(blob.subarray(12, -16)), decipher.final()]);
}

/**
 * Short public fingerprint of a data key (HMAC, so it reveals nothing about
 * the key). Every encrypted value records it, so values sealed under another
 * data key (e.g. after a merge where one branch ran `mlj rotate`) are spotted by name.
 */
export function keyId(key: Buffer): string {
  return createHmac("sha256", key).update("miljo/v1/key-id").digest("hex").slice(0, 8);
}

/** Associated data binding a wrapped data key to its project and environment. */
export const wrapAad = (ctx: Context) => JSON.stringify(["miljo/v1/key", ctx.project, ctx.environment]);

/** `encrypted:<keyId>:<base64>`, bound to its project, environment and name so it can't be moved between them. */
export function encryptValue(ctx: Context, key: Buffer, name: string, value: string): string {
  return `encrypted:${keyId(key)}:${seal(key, value, valueAad(ctx, name)).toString("base64")}`;
}

/** Throws if the value doesn't open with `key`. */
export function decryptValue(ctx: Context, key: Buffer, name: string, value: string): string {
  return open(key, Buffer.from(value.split(":")[2]!, "base64"), valueAad(ctx, name)).toString("utf8");
}

const valueAad = (ctx: Context, name: string) => JSON.stringify(["miljo/v1/value", ctx.project, ctx.environment, name]);
