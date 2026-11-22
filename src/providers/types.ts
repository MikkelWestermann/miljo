export interface WrapContext {
  project: string;
  environment: string;
}

export interface WrappedKey {
  /** Opaque, provider-specific string stored in the env file. */
  wrapped: string;
  /** Exact key version used to wrap, when the provider needs it to unwrap (Azure). */
  keyVersion?: string;
}

/** A KMS only has to do one thing for miljo: wrap and unwrap a 32-byte data key. */
export interface Provider {
  wrap(dataKey: Buffer, ctx: WrapContext): Promise<WrappedKey>;
  unwrap(key: WrappedKey, ctx: WrapContext): Promise<Buffer>;
}

/** Associated data binding a wrapped key to its project + environment. */
export function wrapAad(ctx: WrapContext): string {
  return JSON.stringify(["miljo/v1/key", ctx.project, ctx.environment]);
}
