/** An expected, user-facing failure. Printed without a stack trace. */
export class MiljoError extends Error {
  constructor(
    message: string,
    readonly hint?: string,
  ) {
    super(message);
    this.name = "MiljoError";
  }
}
