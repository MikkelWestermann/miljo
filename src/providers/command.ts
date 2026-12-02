import { randomBytes } from "node:crypto";
import type { CommandKms } from "../config";
import { deriveKey, open, seal, wrapAad } from "../crypto";
import { MiljoError } from "../errors";
import { capture } from "../shell";
import { warn } from "../ui";
import type { Provider, WrapContext } from ".";

/** Marks a data key sealed with a scrypt-stretched secret. */
const PREFIX = "k2.";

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
  const env = (ctx: WrapContext) => ({ MILJO_PROJECT: ctx.project, MILJO_ENVIRONMENT: ctx.environment });

  if (!cfg.keyCommand) {
    return {
      async wrap(dataKey, ctx) {
        const input = `${dataKey.toString("base64")}\n`;
        return { wrapped: await capture(cfg.wrapCommand!, { what: "kms wrapCommand", input, env: env(ctx), required: true }) };
      },
      async unwrap({ wrapped }, ctx) {
        return Buffer.from(await capture(cfg.unwrapCommand!, { what: "kms unwrapCommand", input: `${wrapped}\n`, env: env(ctx) }), "base64");
      },
    };
  }

  const keyCommand = cfg.keyCommand;
  const secret = (ctx: WrapContext) => capture(keyCommand, { what: "kms keyCommand", env: env(ctx), required: true });
  const info = (ctx: WrapContext) => `miljo/v1/kek/${ctx.project}/${ctx.environment}`;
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
      const blob = seal(deriveKey(value, salt, info(ctx)), dataKey, wrapAad(ctx));
      return { wrapped: PREFIX + Buffer.concat([salt, blob]).toString("base64") };
    },
    async unwrap({ wrapped }, ctx) {
      const value = await secret(ctx);
      const raw = Buffer.from(wrapped.slice(PREFIX.length), "base64");
      try {
        return open(deriveKey(value, raw.subarray(0, 16), info(ctx)), raw.subarray(16), wrapAad(ctx));
      } catch {
        throw new MiljoError(
          "kms keyCommand: the secret it printed does not unlock this environment",
          "the secret changed since the file was sealed, or the file belongs to another project/environment",
        );
      }
    },
  };
}
