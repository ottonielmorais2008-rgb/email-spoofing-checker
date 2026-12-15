import { describeError, isAbort } from "./errors";
import { lookupMx, lookupTxt, type TxtAnswer } from "./dns";
import { analyseDkim, type DkimAnalysis } from "./dkim";
import { analyseDmarc, type DmarcAnalysis } from "./dmarc";
import { analyseSpf, countSpfLookups, type SpfAnalysis, type SpfLookupResult } from "./spf";
import { isNullMx, type MxHost } from "./txt";

export interface CheckInput {
  domain: string;
  selector?: string;
}

export interface CheckResult {
  domain: string;
  selector?: string;
  /** When the DNS answers were received, as an ISO string in UTC. */
  checkedAt: string;
  exists: boolean;
  mx: { hosts: MxHost[]; nullMx: boolean; noMx: boolean };
  spf: SpfAnalysis;
  spfLookups?: SpfLookupResult;
  dmarc: DmarcAnalysis;
  dkim?: DkimAnalysis;
  /** Raw TXT records, for the "records found" details. */
  raw: { spf: string[]; dmarc: string[]; dkim?: string[] };
}

export class DomainNotFound extends Error {
  constructor(readonly domain: string) {
    super(`The domain ${domain} does not exist.`);
    this.name = "DomainNotFound";
  }
}

export async function runCheck(input: CheckInput, signal?: AbortSignal, now: () => Date = () => new Date()): Promise<CheckResult> {
  const { domain, selector } = input;
  const [txt, dmarcTxt, mx, dkimTxt] = await Promise.all([
    lookupTxt(domain, signal),
    lookupTxt(`_dmarc.${domain}`, signal),
    lookupMx(domain, signal),
    selector ? lookupTxt(`${selector}._domainkey.${domain}`, signal) : Promise.resolve<TxtAnswer | undefined>(undefined),
  ]);

  // NXDOMAIN on the domain itself means it does not exist. A missing _dmarc name is normal and just means "no DMARC".
  if (txt.status === 3 && mx.status === 3) throw new DomainNotFound(domain);

  const spf = analyseSpf(txt.records);
  let spfLookups: SpfLookupResult | undefined;
  if (spf.record && spf.state === "found") {
    spfLookups = await countSpfLookups(domain, spf.record, (name) => lookupTxt(name, signal));
  }

  return {
    domain,
    selector,
    checkedAt: now().toISOString(),
    exists: true,
    mx: { hosts: mx.hosts, nullMx: isNullMx(mx.hosts), noMx: mx.hosts.length === 0 },
    spf,
    spfLookups,
    dmarc: analyseDmarc(dmarcTxt.records),
    dkim: dkimTxt ? analyseDkim(dkimTxt.records) : undefined,
    raw: { spf: txt.records, dmarc: dmarcTxt.records, dkim: dkimTxt?.records },
  };
}

export function explainFailure(error: unknown): string {
  return describeError(error);
}

export { isAbort };
