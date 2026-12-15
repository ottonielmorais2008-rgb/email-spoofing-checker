import { ApiError } from "./errors";
import { getJson } from "./http";
import { mxRecords, txtRecords, type MxHost } from "./txt";

export const DOH_URL = "https://cloudflare-dns.com/dns-query";

export function dohUrl(name: string, type: "TXT" | "MX"): string {
  return `${DOH_URL}?name=${encodeURIComponent(name)}&type=${type}`;
}

async function query(name: string, type: "TXT" | "MX", signal?: AbortSignal): Promise<unknown> {
  return getJson(dohUrl(name, type), { signal });
}

export interface TxtAnswer {
  status: number;
  records: string[];
}

export async function lookupTxt(name: string, signal?: AbortSignal): Promise<TxtAnswer> {
  const body = await query(name, "TXT", signal);
  let parsed;
  try {
    parsed = txtRecords(body);
  } catch {
    throw new ApiError("parse", "The DNS service sent data in a format this page could not read");
  }
  if (parsed.status === 2) throw new ApiError("http", "The DNS service could not answer (SERVFAIL)");
  if (parsed.truncated) throw new ApiError("parse", "The DNS answer was cut short");
  return { status: parsed.status, records: parsed.records };
}

export async function lookupMx(name: string, signal?: AbortSignal): Promise<{ status: number; hosts: MxHost[] }> {
  const body = await query(name, "MX", signal);
  try {
    return mxRecords(body);
  } catch {
    throw new ApiError("parse", "The DNS service sent data in a format this page could not read");
  }
}
