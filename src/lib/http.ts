import { ApiError } from "./errors";

export interface RequestOptions {
  signal?: AbortSignal;
  timeoutMs?: number;
}

export const DEFAULT_TIMEOUT_MS = 10_000;

/**
 * GET a JSON document. Every failure becomes an ApiError with a kind the UI can describe:
 * network, timeout, http, parse or aborted (the caller cancelled it).
 * Timeout and caller cancellation both use AbortController.
 */
export async function getJson(url: string, options: RequestOptions = {}): Promise<unknown> {
  const { signal, timeoutMs = DEFAULT_TIMEOUT_MS } = options;
  if (signal?.aborted) throw new ApiError("aborted", "Request cancelled.");

  const controller = new AbortController();
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, timeoutMs);
  const onCallerAbort = () => controller.abort();
  signal?.addEventListener("abort", onCallerAbort, { once: true });

  const cancelledOrTimedOut = () => {
    if (signal?.aborted) return new ApiError("aborted", "Request cancelled.");
    if (timedOut) return new ApiError("timeout", `No response within ${Math.round(timeoutMs / 1000)} seconds.`);
    return undefined;
  };

  try {
    let response: Response;
    try {
      response = await fetch(url, { signal: controller.signal, headers: { Accept: "application/dns-json" } });
    } catch (error) {
      const reason = cancelledOrTimedOut();
      if (reason) throw reason;
      if (error instanceof DOMException && error.name === "AbortError") throw new ApiError("aborted", "Request cancelled.");
      throw new ApiError("network", "The network request failed.");
    }
    if (!response.ok) throw new ApiError("http", `HTTP ${response.status}`, response.status);
    try {
      return await response.json();
    } catch {
      throw cancelledOrTimedOut() ?? new ApiError("parse", "The response was not valid JSON.");
    }
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener("abort", onCallerAbort);
  }
}
