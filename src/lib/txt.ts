/** Join the quoted character-strings of a DNS TXT record into one string. */
export function joinTxt(data: string): string {
  const parts = [...data.matchAll(/"((?:[^"\\]|\\.)*)"/g)].map((m) => m[1].replace(/\\(.)/g, "$1"));
  return parts.length > 0 ? parts.join("") : data.trim();
}

export interface DnsAnswer {
  name: string;
  type: number;
  data: string;
}

export interface DnsJson {
  Status: number;
  Answer?: DnsAnswer[];
}

export const RCODE_NXDOMAIN = 3;
export const RCODE_SERVFAIL = 2;

/** TXT strings from a DNS-over-HTTPS JSON answer, following CNAME answers when the TXT is published under another name. */
export function txtRecords(body: unknown): { status: number; records: string[]; truncated: boolean } {
  const d = body as DnsJson & { TC?: boolean };
  if (typeof d !== "object" || d === null || typeof d.Status !== "number") throw new Error("not a DNS JSON answer");
  const answers = Array.isArray(d.Answer) ? d.Answer : [];
  return { status: d.Status, records: answers.filter((a) => a.type === 16 && typeof a.data === "string").map((a) => joinTxt(a.data)), truncated: d.TC === true };
}

export interface MxHost {
  preference: number;
  host: string;
}

export function mxRecords(body: unknown): { status: number; hosts: MxHost[] } {
  const d = body as DnsJson;
  if (typeof d !== "object" || d === null || typeof d.Status !== "number") throw new Error("not a DNS JSON answer");
  const answers = Array.isArray(d.Answer) ? d.Answer : [];
  const hosts: MxHost[] = [];
  for (const a of answers) {
    if (a.type !== 15 || typeof a.data !== "string") continue;
    const m = /^(\d+)\s+(\S+)$/.exec(a.data.trim());
    if (m) hosts.push({ preference: Number(m[1]), host: m[2].replace(/\.$/, "") });
  }
  return { status: d.Status, hosts: hosts.sort((a, b) => a.preference - b.preference) };
}

/** RFC 7505 null MX: a single "0 ." record means the domain accepts no mail. */
export const isNullMx = (hosts: MxHost[]) => hosts.length === 1 && hosts[0].host === "";
