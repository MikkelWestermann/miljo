import { randomBytes } from "node:crypto";
import type { CommandKms } from "../config";
import { deriveKey, deriveKeySlow, open, seal } from "../crypto";
import { MiljoError } from "../errors";
import { capture } from "../shell";
import { warn } from "../ui";
import { wrapAad, type Provider, type WrapContext } from "./types";

/** k2: scrypt-stretched secret. k1 (HKDF only) is still unwrapped; `mlj rotate` upgrades it. */
const PREFIX = "k2.";
const LEGACY_PREFIX = "k1.";
/** Shorter secrets get a warning: the salt and sealed key are in git, so they can be guessed offline. */
const MIN_SECRET_LENGTH = 20;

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

  if (cfg.keyCommand) {
    const keyCommand = cfg.keyCommand;
    const secret = (ctx: WrapContext) => capture(keyCommand, { what: "kms keyCommand", env: env(ctx), required: true });
    const info = (ctx: WrapContext) => `miljo/v1/kek/${ctx.project}/${ctx.environment}`;
    return {
      async wrap(dataKey, ctx) {
        const value = await secret(ctx);
        if (value.length < MIN_SECRET_LENGTH) {
          warn(
            `the secret printed by keyCommand is only ${value.length} characters. The sealed key is committed to git, ` +
              `so a short or guessable secret can be brute-forced offline: use a long random one (e.g. 1Password's generator)`,
          );
        }
        const salt = randomBytes(16);
        const blob = seal(deriveKeySlow(value, salt, info(ctx)), dataKey, wrapAad(ctx));
        return { wrapped: PREFIX + Buffer.concat([salt, blob]).toString("base64") };
      },
      async unwrap({ wrapped }, ctx) {
        const legacy = wrapped.startsWith(LEGACY_PREFIX);
        if (!legacy && !wrapped.startsWith(PREFIX)) throw new MiljoError("kms keyCommand: env file was not sealed with a keyCommand");
        const raw = Buffer.from(wrapped.slice(PREFIX.length), "base64");
        const salt = raw.subarray(0, 16);
        try {
          const value = await secret(ctx);
          const kek = legacy ? deriveKey(value, salt, info(ctx)) : deriveKeySlow(value, salt, info(ctx));
          return open(kek, raw.subarray(16), wrapAad(ctx));
        } catch (err) {
          if (err instanceof MiljoError) throw err;
          throw new MiljoError(
            "kms keyCommand: the secret it printed does not unlock this environment",
            "the secret changed since the file was sealed, or the file belongs to another project/environment",
          );
        }
      },
    };
  }

  const { wrapCommand, unwrapCommand } = cfg as Required<Pick<CommandKms, "wrapCommand" | "unwrapCommand">>;
  return {
    async wrap(dataKey, ctx) {
      const input = `${dataKey.toString("base64")}\n`;
      return { wrapped: await capture(wrapCommand, { what: "kms wrapCommand", input, env: env(ctx), required: true }) };
    },
    async unwrap({ wrapped }, ctx) {
      return Buffer.from(await capture(unwrapCommand, { what: "kms unwrapCommand", input: `${wrapped}\n`, env: env(ctx) }), "base64");
    },
  };
}
