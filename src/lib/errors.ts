export type ApiErrorKind = "network" | "timeout" | "http" | "parse" | "aborted";

export class ApiError extends Error {
  readonly kind: ApiErrorKind;
  readonly status?: number;

  constructor(kind: ApiErrorKind, message: string, status?: number) {
    super(message);
    this.name = "ApiError";
    this.kind = kind;
    this.status = status;
  }
}

export const isAbort = (error: unknown) => error instanceof ApiError && error.kind === "aborted";

/** A short, plain-English reason, used inside a sentence. */
export function describeError(error: unknown): string {
  if (!(error instanceof ApiError)) return "something went wrong";
  switch (error.kind) {
    case "network":
      return "the DNS service could not be reached";
    case "timeout":
      return "the DNS service did not answer in time";
    case "parse":
      return "the DNS service sent data in a format this page could not read";
    case "aborted":
      return "the request was cancelled";
    case "http":
      return `the DNS service answered with an error (HTTP ${error.status ?? "unknown"})`;
  }
}
