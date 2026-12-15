
export type Qualifier = "+" | "-" | "~" | "?";

export interface SpfTerm {
  raw: string;
  qualifier: Qualifier;
  /** Mechanism or modifier name, lower case: all, include, a, mx, ptr, ip4, ip6, exists, redirect, exp, or an unknown name. */
  name: string;
  value?: string;
  kind: "mechanism" | "modifier";
}

export interface SpfRecord {
  raw: string;
  terms: SpfTerm[];
  all?: Qualifier;
  errors: string[];
  warnings: string[];
  /** Terms that each cost one DNS lookup when a receiver evaluates the record (RFC 7208 section 4.6.4). */
  lookupTerms: number;
  bytes: number;
}

export interface SpfAnalysis {
  state: "missing" | "multiple" | "found";
  records: string[];
  record?: SpfRecord;
}

const isSpf = (txt: string) => /^v=spf1(\s|$)/i.test(txt.trim());

export function findSpfRecords(txts: string[]): string[] {
  return txts.filter(isSpf).map((t) => t.trim());
}

const DOMAIN = /^(%\{[slodiphcrtk]\d*[r]?[-.+,/_=]*\}|[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?)(\.((%\{[slodiphcrtk]\d*[r]?[-.+,/_=]*\})|[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?))*\.?$/i;
const IPV4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\/(\d{1,2}))?$/;

function validIp4(value: string): boolean {
  const m = IPV4.exec(value);
  if (!m) return false;
  if (!m.slice(1, 5).every((o) => Number(o) <= 255 && !/^0\d/.test(o))) return false;
  return m[5] === undefined || Number(m[5]) <= 32;
}

function validIp6(value: string): boolean {
  const [addr, prefix, extra] = value.split("/");
  if (extra !== undefined) return false;
  if (prefix !== undefined && (!/^\d{1,3}$/.test(prefix) || Number(prefix) > 128)) return false;
  if (!/^[0-9a-f:.]+$/i.test(addr) || !addr.includes(":")) return false;
  try {
    new URL(`http://[${addr}]/`);
    return true;
  } catch {
    return false;
  }
}

const LOOKUP_NAMES = new Set(["include", "a", "mx", "ptr", "exists", "redirect"]);
const KNOWN = new Set(["all", "include", "a", "mx", "ptr", "ip4", "ip6", "exists", "redirect", "exp"]);

export function parseSpf(raw: string): SpfRecord {
  const errors: string[] = [];
  const warnings: string[] = [];
  const tokens = raw.trim().split(/\s+/);
  const terms: SpfTerm[] = [];
  if (!/^v=spf1$/i.test(tokens[0])) errors.push("The record must start with v=spf1.");
  if (tokens[0] !== "v=spf1") warnings.push(`The version is written as "${tokens[0]}". It should be lower case: v=spf1.`);

  for (const token of tokens.slice(1)) {
    let rest = token;
    let qualifier: Qualifier = "+";
    if (/^[+\-~?]/.test(rest)) {
      qualifier = rest[0] as Qualifier;
      rest = rest.slice(1);
    }
    const mod = /^([a-z][a-z0-9_.-]*)=(.*)$/i.exec(rest);
    if (mod && !/^(a|mx)$/i.test(mod[1])) {
      const name = mod[1].toLowerCase();
      terms.push({ raw: token, qualifier: "+", name, value: mod[2], kind: "modifier" });
      if (name !== "redirect" && name !== "exp") warnings.push(`Unknown modifier "${mod[1]}". Unknown modifiers are ignored by receivers.`);
      else if (!mod[2] || !DOMAIN.test(mod[2])) errors.push(`The ${name} modifier needs a valid domain name: "${token}".`);
      continue;
    }
    const mech = /^([a-z][a-z0-9_-]*)(?::([^/]*))?(?:\/(\d{1,3}))?(?:\/\/(\d{1,3}))?$/i.exec(rest) ?? /^([a-z][a-z0-9_-]*)(.*)$/i.exec(rest);
    if (!mech) {
      errors.push(`Could not read the term "${token}".`);
      continue;
    }
    const name = mech[1].toLowerCase();
    const term: SpfTerm = { raw: token, qualifier, name, kind: "mechanism" };
    terms.push(term);
    if (!KNOWN.has(name)) {
      errors.push(`Unknown mechanism "${mech[1]}".`);
      continue;
    }
    if (name === "all") {
      if (rest.length !== 3) errors.push(`"${token}" is not valid: "all" takes no value.`);
    } else if (name === "ip4") {
      const value = rest.slice(4);
      if (!rest.startsWith(mech[1] + ":") || !validIp4(value)) errors.push(`"${token}" is not a valid IPv4 address or range.`);
    } else if (name === "ip6") {
      const value = rest.slice(4);
      if (!rest.startsWith(mech[1] + ":") || !validIp6(value)) errors.push(`"${token}" is not a valid IPv6 address or range.`);
    } else if (name === "include" || name === "exists") {
      const value = rest.slice(name.length + 1);
      if (!rest.toLowerCase().startsWith(name + ":") || !value || !DOMAIN.test(value)) errors.push(`"${token}" needs a valid domain name after the colon.`);
    } else if (name === "a" || name === "mx" || name === "ptr") {
      const tail = rest.slice(name.length);
      if (tail && !/^(:[^/]*)?(\/\d{1,3})?(\/\/\d{1,3})?$/.test(tail)) errors.push(`"${token}" is not valid.`);
      else if (tail.startsWith(":") && !DOMAIN.test(tail.slice(1).split("/")[0])) errors.push(`"${token}" has an invalid domain name.`);
    }
  }

  const alls = terms.filter((t) => t.kind === "mechanism" && t.name === "all");
  const redirects = terms.filter((t) => t.kind === "modifier" && t.name === "redirect");
  if (alls.length > 1) errors.push("The record has more than one \"all\" mechanism.");
  if (redirects.length > 1) errors.push("The record has more than one redirect modifier.");
  if (alls.length > 0) {
    const last = terms[terms.length - 1];
    if (!(last.kind === "mechanism" && last.name === "all")) warnings.push("The \"all\" mechanism is not the last term, so anything after it is never reached.");
  }
  if (alls.length === 0 && redirects.length === 0) warnings.push("The record has no \"all\" mechanism and no redirect, so the default \"?all\" (neutral) applies.");
  if (terms.some((t) => t.name === "ptr")) warnings.push("The ptr mechanism is discouraged by RFC 7208 because it is slow and unreliable.");

  const lookupTerms = terms.filter((t) => LOOKUP_NAMES.has(t.name)).length;
  if (lookupTerms > 10) errors.push(`The record itself has ${lookupTerms} terms that need a DNS lookup. The limit is 10.`);
  const bytes = new TextEncoder().encode(raw).length;
  if (bytes > 450) warnings.push(`The record is ${bytes} bytes. The NCSC says an SPF record should be 450 bytes or fewer.`);

  return { raw, terms, all: alls[0]?.qualifier, errors, warnings, lookupTerms, bytes };
}

export function analyseSpf(txts: string[]): SpfAnalysis {
  const records = findSpfRecords(txts);
  if (records.length === 0) return { state: "missing", records };
  if (records.length > 1) return { state: "multiple", records, record: parseSpf(records[0]) };
  return { state: "found", records, record: parseSpf(records[0]) };
}

// Lookup counting, including records pulled in by include and redirect ---------------------------------------------

export interface SpfLookupResult {
  /** DNS lookups needed to evaluate the record, following include and redirect, capped for safety. */
  count: number;
  overLimit: boolean;
  /** Domains referenced by include or redirect that could not be read, with the reason. */
  problems: string[];
  /** True when a referenced record could not be fetched, so the count is a lower bound. */
  incomplete: boolean;
}

export type TxtResolver = (name: string) => Promise<{ status: number; records: string[] }>;

const MAX_DEPTH = 12;

/** Expand the domain-spec macros that can be expanded without message details (only %{d}); others are left alone. */
function targetOf(term: SpfTerm, current: string): string | undefined {
  let value: string | undefined;
  if (term.name === "include" || term.name === "exists" || term.name === "redirect") {
    value = term.name === "redirect" ? term.value : term.raw.replace(/^[+\-~?]/, "").slice(term.name.length + 1);
  } else if (term.name === "a" || term.name === "mx" || term.name === "ptr") {
    const tail = term.raw.replace(/^[+\-~?]/, "").slice(term.name.length);
    value = tail.startsWith(":") ? tail.slice(1).split("/")[0] : current;
  }
  if (value === undefined) return undefined;
  value = value.replace(/\.$/, "").toLowerCase();
  if (value.includes("%{d}")) value = value.replace(/%\{d\}/gi, current);
  return value.includes("%") ? undefined : value;
}

export async function countSpfLookups(domain: string, record: SpfRecord, resolve: TxtResolver): Promise<SpfLookupResult> {
  const result: SpfLookupResult = { count: 0, overLimit: false, problems: [], incomplete: false };
  const path = new Set<string>();

  async function walk(current: string, rec: SpfRecord, depth: number): Promise<void> {
    for (const term of rec.terms) {
      if (!LOOKUP_NAMES.has(term.name)) continue;
      result.count += 1;
      if (result.count > 10) result.overLimit = true;
      if (term.name !== "include" && term.name !== "redirect") continue;
      const target = targetOf(term, current);
      if (!target) {
        result.incomplete = true;
        continue;
      }
      if (depth >= MAX_DEPTH || path.has(target) || target === domain) {
        result.problems.push(`${target}: the include chain is too deep or loops`);
        continue;
      }
      let answer: { status: number; records: string[] };
      try {
        answer = await resolve(target);
      } catch {
        result.incomplete = true;
        result.problems.push(`${target}: could not be looked up`);
        continue;
      }
      if (answer.status === 3) {
        result.problems.push(`${target}: the domain does not exist`);
        continue;
      }
      const spf = findSpfRecords(answer.records);
      if (spf.length !== 1) {
        result.problems.push(spf.length === 0 ? `${target}: has no SPF record` : `${target}: has more than one SPF record`);
        continue;
      }
      path.add(target);
      await walk(target, parseSpf(spf[0]), depth + 1);
      path.delete(target);
    }
  }

  await walk(domain, record, 0);
  return result;
}

