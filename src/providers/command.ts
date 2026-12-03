import { hkdfSync, randomBytes, scryptSync } from "node:crypto";
import type { CommandKms, Context } from "../config";
import { open, seal, wrapAad } from "../crypto";
import { MiljoError } from "../errors";
import { capture } from "../shell";
import { warn } from "../ui";
import type { Provider } from ".";

/**
 * Bring-your-own key management via shell commands. Two modes:
 *
 * - `keyCommand`: prints a master secret (1Password, Vault, Doppler, `printenv X`...).
 *   The data key is wrapped locally with a key derived from that secret.
 * - `wrapCommand` + `unwrapCommand`: delegate wrapping entirely, KMS-style.
 *   wrap gets the base64 data key on stdin and prints the wrapped form;
 *   unwrap gets the wrapped form on stdin and prints the base64 data key.
 *
 * Commands get MILJO_PROJECT and MILJO_ENVIRONMENT in their environment.
 */
export function commandProvider(cfg: CommandKms): Provider {
  const env = (ctx: Context) => ({ MILJO_PROJECT: ctx.project, MILJO_ENVIRONMENT: ctx.environment });

  if (!cfg.keyCommand) {
    return {
      async wrap(dataKey, ctx) {
        return { wrapped: await capture(cfg.wrapCommand!, { what: "kms wrapCommand", input: `${dataKey.toString("base64")}\n`, env: env(ctx), required: true }) };
      },
      async unwrap({ wrapped }, ctx) {
        return Buffer.from(await capture(cfg.unwrapCommand!, { what: "kms unwrapCommand", input: `${wrapped}\n`, env: env(ctx) }), "base64");
      },
    };
  }

  const secret = (ctx: Context) => capture(cfg.keyCommand!, { what: "kms keyCommand", env: env(ctx), required: true });
  /**
   * The key-encryption key, from a secret that may be human-chosen. The salt
   * and sealed data key sit in git, so scrypt (32 MiB, roughly 100-250 ms)
   * makes offline guessing expensive.
   */
  const kek = (secret: string, salt: Buffer, ctx: Context) => {
    const stretched = scryptSync(secret, salt, 32, { N: 2 ** 15, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
    return Buffer.from(hkdfSync("sha256", stretched, salt, `miljo/v1/kek/${ctx.project}/${ctx.environment}`, 32));
  };

  return {
    async wrap(dataKey, ctx) {
      const value = await secret(ctx);
      if (value.length < 20) {
        warn(
          `the secret printed by keyCommand is only ${value.length} characters. The sealed key is committed to git, ` +
            `so a short or guessable secret can be brute-forced offline: use a long random one (e.g. 1Password's generator)`,
        );
      }
      const salt = randomBytes(16);
      return { wrapped: Buffer.concat([salt, seal(kek(value, salt, ctx), dataKey, wrapAad(ctx))]).toString("base64") };
    },
    async unwrap({ wrapped }, ctx) {
      const raw = Buffer.from(wrapped, "base64");
      const key = kek(await secret(ctx), raw.subarray(0, 16), ctx);
      try {
        return open(key, raw.subarray(16), wrapAad(ctx));
      } catch {
        throw new MiljoError(
          "kms keyCommand: the secret it printed does not unlock this environment",
          "the secret changed since the file was sealed, or the file belongs to another project/environment",
        );
      }
    },
  };
}
