import { createCipheriv, createDecipheriv, createHmac, hkdfSync, randomBytes, scryptSync } from "node:crypto";

export const KEY_BYTES = 32;
const NONCE_BYTES = 12;
const TAG_BYTES = 16;

export function newDataKey(): Buffer {
  return randomBytes(KEY_BYTES);
}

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
  const nonce = blob.subarray(0, NONCE_BYTES);
  const tag = blob.subarray(blob.length - TAG_BYTES);
  const body = blob.subarray(NONCE_BYTES, blob.length - TAG_BYTES);
  const decipher = createDecipheriv("aes-256-gcm", key, nonce);
  decipher.setAAD(Buffer.from(aad, "utf8"));
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(body), decipher.final()]);
}

/**
 * Short public fingerprint of a data key (HMAC, so it reveals nothing about
 * the key). Lets miljo name values that were sealed under a different data
 * key, e.g. after a merge where one branch ran `mlj rotate`.
 */
export function keyId(key: Buffer): string {
  return createHmac("sha256", key).update("miljo/v1/key-id").digest("hex").slice(0, 8);
}

/** Legacy (`k1.`) key derivation: fast HKDF, fine for random secrets only. Kept to unlock existing files. */
export function deriveKey(secret: string, salt: Buffer, info: string): Buffer {
  return Buffer.from(hkdfSync("sha256", secret, salt, info, KEY_BYTES));
}

/** scrypt parameters for `k2.`: 32 MiB and roughly 100-250 ms, once per launch. */
const SCRYPT = { N: 2 ** 15, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };

/**
 * Derive a key-encryption key from a secret that may be human-chosen. The
 * salt and sealed data key sit in git, so the derivation is deliberately slow
 * to make offline guessing expensive.
 */
export function deriveKeySlow(secret: string, salt: Buffer, info: string): Buffer {
  const stretched = scryptSync(secret, salt, KEY_BYTES, SCRYPT);
  return Buffer.from(hkdfSync("sha256", stretched, salt, info, KEY_BYTES));
}
