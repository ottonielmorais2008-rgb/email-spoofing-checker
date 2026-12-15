export type Policy = "none" | "quarantine" | "reject";

export interface DmarcRecord {
  raw: string;
  tags: Record<string, string>;
  p?: Policy;
  sp?: Policy;
  pct?: number;
  rua: string[];
  ruf: string[];
  adkim?: "r" | "s";
  aspf?: "r" | "s";
  errors: string[];
  warnings: string[];
}

export interface DmarcAnalysis {
  state: "missing" | "multiple" | "found" | "invalid-version";
  records: string[];
  record?: DmarcRecord;
}

const isDmarc = (txt: string) => /^v=DMARC1(\s*;|\s*$)/i.test(txt.trim());
const POLICIES = new Set(["none", "quarantine", "reject"]);
const KNOWN = new Set(["v", "p", "sp", "pct", "rua", "ruf", "adkim", "aspf", "fo", "rf", "ri", "np"]);

export function parseDmarc(raw: string): DmarcRecord {
  const errors: string[] = [];
  const warnings: string[] = [];
  const tags: Record<string, string> = {};
  const parts = raw.trim().replace(/;$/, "").split(";");
  const order: string[] = [];
  for (const part of parts) {
    if (!part.trim()) continue;
    const m = /^\s*([a-z]+)\s*=\s*(.*?)\s*$/i.exec(part);
    if (!m) {
      errors.push(`Could not read "${part.trim()}". Tags are written as name=value, separated by semicolons.`);
      continue;
    }
    const name = m[1].toLowerCase();
    if (name in tags) warnings.push(`The tag "${name}" appears more than once. Only the first is used.`);
    else {
      tags[name] = m[2];
      order.push(name);
    }
  }
  if (order[0] !== "v" || tags.v !== "DMARC1") errors.push('The first tag must be "v=DMARC1".');
  for (const name of order) if (!KNOWN.has(name)) warnings.push(`Unknown tag "${name}" is ignored by receivers.`);

  const policy = (name: "p" | "sp"): Policy | undefined => {
    const value = tags[name];
    if (value === undefined) return undefined;
    if (!POLICIES.has(value.toLowerCase())) {
      errors.push(`"${name}=${value}" is not valid. Use none, quarantine or reject.`);
      return undefined;
    }
    if (value !== value.toLowerCase()) warnings.push(`"${name}=${value}" should be lower case.`);
    return value.toLowerCase() as Policy;
  };
  const p = policy("p");
  const sp = policy("sp");
  if (tags.p === undefined) errors.push('The record has no "p" tag, which sets the policy.');

  let pct: number | undefined;
  if (tags.pct !== undefined) {
    if (!/^\d{1,3}$/.test(tags.pct) || Number(tags.pct) > 100) errors.push(`"pct=${tags.pct}" is not valid. Use a whole number from 0 to 100.`);
    else pct = Number(tags.pct);
  }

  const uris = (name: "rua" | "ruf"): string[] => {
    const value = tags[name];
    if (value === undefined) return [];
    const list = value.split(",").map((s) => s.trim()).filter(Boolean);
    for (const uri of list) {
      if (!/^mailto:[^@\s]+@[^@\s]+\.[^@\s]+(!\d+[kmgt]?)?$/i.test(uri) && !/^https:\/\//i.test(uri)) {
        errors.push(`"${uri}" in ${name} is not a valid report address. Use mailto: followed by an email address.`);
      }
    }
    return list;
  };
  const rua = uris("rua");
  const ruf = uris("ruf");

  const align = (name: "adkim" | "aspf"): "r" | "s" | undefined => {
    const value = tags[name];
    if (value === undefined) return undefined;
    if (!/^[rs]$/i.test(value)) {
      errors.push(`"${name}=${value}" is not valid. Use r (relaxed) or s (strict).`);
      return undefined;
    }
    return value.toLowerCase() as "r" | "s";
  };

  return { raw, tags, p, sp, pct, rua, ruf, adkim: align("adkim"), aspf: align("aspf"), errors, warnings };
}

export function analyseDmarc(txts: string[]): DmarcAnalysis {
  const records = txts.filter(isDmarc).map((t) => t.trim());
  if (records.length === 0) {
    const looksLike = txts.find((t) => /^v=dmarc/i.test(t.trim()));
    if (looksLike) return { state: "invalid-version", records: [looksLike.trim()], record: parseDmarc(looksLike.trim()) };
    return { state: "missing", records };
  }
  if (records.length > 1) return { state: "multiple", records, record: parseDmarc(records[0]) };
  return { state: "found", records, record: parseDmarc(records[0]) };
}

