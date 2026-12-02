/**
 * Programmer and configuration errors.
 *
 * Expected protocol outcomes (a bad assertion, an undeliverable receipt, a
 * webhook with a bad signature) are returned as typed results and never throw.
 * Throw only when the integration itself is misconfigured or an input cannot
 * produce a valid protocol message.
 */
export class AgentRegistrarError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "AgentRegistrarError";
    this.code = code;
  }
}

export function isAgentRegistrarError(
  value: unknown,
): value is AgentRegistrarError {
  return value instanceof AgentRegistrarError;
}
