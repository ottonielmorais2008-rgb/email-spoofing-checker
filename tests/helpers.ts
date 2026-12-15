import { readFileSync } from "node:fs";
import { vi } from "vitest";

export function fixture(name: string): unknown {
  return JSON.parse(readFileSync(new URL(`./fixtures/${name}.json`, import.meta.url), "utf8"));
}

export const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

/** A DNS-over-HTTPS answer with the given TXT strings. */
export const txtAnswer = (records: string[], status = 0) => ({ Status: status, Answer: records.map((r) => ({ name: "x", type: 16, data: `"${r.replace(/"/g, '\\"')}"` })) });
export const mxAnswer = (hosts: string[], status = 0) => ({ Status: status, Answer: hosts.map((h, i) => ({ name: "x", type: 15, data: `${(i + 1) * 10} ${h}` })) });

export interface FakeZone {
  txt?: Record<string, string[] | { status: number }>;
  mx?: Record<string, string[] | { status: number }>;
}

/** Serves a fake DNS zone over fetch. Names are lower case without a trailing dot. */
export function mockDns(zone: FakeZone, opts: { fail?: (url: string) => Response | Promise<Response> | undefined } = {}) {
  const calls: string[] = [];
  const fetchMock = vi.fn(async (input: string | URL | Request) => {
    const url = String(input);
    calls.push(url);
    const forced = opts.fail?.(url);
    if (forced) return forced;
    const u = new URL(url);
    const name = (u.searchParams.get("name") ?? "").toLowerCase();
    const type = u.searchParams.get("type");
    if (type === "MX") {
      const v = zone.mx?.[name];
      if (v && !Array.isArray(v)) return json({ Status: v.status });
      return json(mxAnswer(v ?? []));
    }
    const v = zone.txt?.[name];
    if (v && !Array.isArray(v)) return json({ Status: v.status });
    return json(txtAnswer(v ?? []));
  });
  vi.stubGlobal("fetch", fetchMock);
  return { fetchMock, calls };
}
