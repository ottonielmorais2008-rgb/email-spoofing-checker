import { afterEach, describe, expect, it, vi } from "vitest";
import { DomainNotFound, runCheck, type CheckResult } from "../src/lib/check";
import { buildReport } from "../src/lib/score";
import { ApiError } from "../src/lib/errors";
import { fixture, json, mockDns } from "./helpers";
import { joinTxt } from "../src/lib/txt";

afterEach(() => vi.unstubAllGlobals());

const NOW = () => new Date("2026-12-15T16:00:00Z");

/** A zone built from saved real Cloudflare answers is not needed here: zones are written out so each case is clear. */
const good = {
  txt: { "good.example": ["v=spf1 ip4:192.0.2.0/24 -all"], "_dmarc.good.example": ["v=DMARC1; p=reject; rua=mailto:d@good.example"] },
  mx: { "good.example": ["mail.good.example."] },
};

async function check(domain: string, selector?: string) {
  return runCheck({ domain, selector }, undefined, NOW);
}

describe("runCheck", () => {
  it("collects SPF, DMARC and MX and records when it checked", async () => {
    mockDns(good);
    const r = await check("good.example");
    expect(r.checkedAt).toBe("2026-12-15T16:00:00.000Z");
    expect(r.spf.state).toBe("found");
    expect(r.dmarc.record?.p).toBe("reject");
    expect(r.mx.hosts).toEqual([{ preference: 10, host: "mail.good.example" }]);
    expect(r.dkim).toBeUndefined();
  });

  it("asks for the DKIM record only when a selector is given", async () => {
    const { calls } = mockDns({ ...good, txt: { ...good.txt, "s1._domainkey.good.example": ["v=DKIM1; k=rsa; p=AAAA"] } });
    const r = await check("good.example", "s1");
    expect(calls.some((c) => c.includes("s1._domainkey.good.example"))).toBe(true);
    expect(r.dkim?.state).toBe("found");
    const second = mockDns(good);
    await check("good.example");
    expect(second.calls.some((c) => c.includes("_domainkey"))).toBe(false);
  });

  it("queries the right names and types", async () => {
    const { calls } = mockDns(good);
    await check("good.example");
    expect(calls.map((c) => c.replace("https://cloudflare-dns.com/dns-query?", "")).sort()).toEqual(["name=_dmarc.good.example&type=TXT", "name=good.example&type=MX", "name=good.example&type=TXT"]);
  });

  it("treats a missing _dmarc name as no DMARC record, not as a missing domain", async () => {
    mockDns({ txt: { "a.example": ["v=spf1 -all"], "_dmarc.a.example": { status: 3 } }, mx: { "a.example": ["mx.a.example."] } });
    expect((await check("a.example")).dmarc.state).toBe("missing");
  });

  it("reports a domain that does not exist", async () => {
    mockDns({ txt: { "nope.example": { status: 3 } }, mx: { "nope.example": { status: 3 } } });
    await expect(check("nope.example")).rejects.toBeInstanceOf(DomainNotFound);
  });

  it("fails when the DNS service returns an HTTP error", async () => {
    mockDns(good, { fail: () => json({}, 503) });
    await expect(check("good.example")).rejects.toBeInstanceOf(ApiError);
  });

  it("fails when the DNS service reports SERVFAIL", async () => {
    mockDns({ txt: { "good.example": { status: 2 } } });
    await expect(check("good.example")).rejects.toThrow(/SERVFAIL/);
  });

  it("recognises a null MX", async () => {
    mockDns({ txt: { "example.com": ["v=spf1 -all"], "_dmarc.example.com": ["v=DMARC1;p=reject"] }, mx: { "example.com": ["."] } });
    const r = await check("example.com");
    expect(r.mx.nullMx).toBe(true);
  });
});

const section = (r: CheckResult, id: string) => buildReport(r).sections.find((s) => s.id === id)!;
const titles = (r: CheckResult, id: string) => section(r, id).findings.map((f) => f.title);

describe("scoring", () => {
  it("gives a well configured domain full marks without DKIM", async () => {
    mockDns(good);
    const report = buildReport(await check("good.example"));
    expect(report.score).toBe(100);
    expect(report.grade).toBe("A");
    expect(report.sections.map((s) => s.id)).toEqual(["spf", "dmarc"]);
    expect(report.notes.map((n) => n.title)).toContain("DKIM not checked");
  });

  it("scores a domain with no SPF and no DMARC at zero", async () => {
    mockDns({ mx: { "bare.example": ["mx.bare.example."] } });
    const report = buildReport(await check("bare.example"));
    expect(report.score).toBe(0);
    expect(report.grade).toBe("F");
    expect(report.sections[1].findings[0].fix).toMatch(/NCSC recommends every domain/);
  });

  it("gives ~all less than -all", async () => {
    mockDns({ ...good, txt: { ...good.txt, "good.example": ["v=spf1 ip4:192.0.2.0/24 ~all"] } });
    const r = await check("good.example");
    expect(section(r, "spf").points).toBe(25);
    expect(titles(r, "spf")).toContain('Ends in "~all" (softfail)');
  });

  it("gives +all no credit for the ending", async () => {
    mockDns({ ...good, txt: { ...good.txt, "good.example": ["v=spf1 +all"] } });
    const r = await check("good.example");
    expect(section(r, "spf").points).toBe(15);
    expect(titles(r, "spf")).toContain('Ends in "+all"');
  });

  it("gives no SPF points for several SPF records", async () => {
    mockDns({ ...good, txt: { ...good.txt, "good.example": ["v=spf1 -all", "v=spf1 ~all"] } });
    const r = await check("good.example");
    expect(section(r, "spf").points).toBe(0);
    expect(titles(r, "spf")[0]).toBe("2 SPF records found");
  });

  it("gives no SPF points for a record with syntax errors", async () => {
    mockDns({ ...good, txt: { ...good.txt, "good.example": ["v=spf1 ip4:999.1.1.1 -all"] } });
    expect(section(await check("good.example"), "spf").points).toBe(0);
  });

  it("loses the lookup points when SPF needs more than 10 lookups", async () => {
    const includes = Array.from({ length: 6 }, (_, i) => `include:i${i}.example`);
    const txt: Record<string, string[]> = { ...good.txt, "good.example": [`v=spf1 ${includes.join(" ")} -all`] };
    for (let i = 0; i < 6; i++) txt[`i${i}.example`] = ["v=spf1 a mx -all"];
    mockDns({ ...good, txt });
    const r = await check("good.example");
    expect(titles(r, "spf").some((t) => /More than 10 DNS lookups/.test(t))).toBe(true);
    expect(section(r, "spf").points).toBe(25);
  });

  it("scores DMARC none below quarantine below reject", async () => {
    const scores: number[] = [];
    for (const p of ["none", "quarantine", "reject"]) {
      mockDns({ ...good, txt: { ...good.txt, "_dmarc.good.example": [`v=DMARC1; p=${p}; rua=mailto:d@good.example`] } });
      scores.push(section(await check("good.example"), "dmarc").points);
    }
    expect(scores[0]).toBeLessThan(scores[1]);
    expect(scores[1]).toBeLessThan(scores[2]);
    expect(scores[2]).toBe(50);
  });

  it("reduces the DMARC score when pct is below 100", async () => {
    mockDns({ ...good, txt: { ...good.txt, "_dmarc.good.example": ["v=DMARC1; p=reject; pct=50; rua=mailto:d@good.example"] } });
    const r = await check("good.example");
    expect(section(r, "dmarc").points).toBe(45);
    expect(titles(r, "dmarc")).toContain("Policy applied to 50% of mail");
  });

  it("notes a missing rua and a weaker subdomain policy", async () => {
    mockDns({ ...good, txt: { ...good.txt, "_dmarc.good.example": ["v=DMARC1; p=reject; sp=none"] } });
    const r = await check("good.example");
    expect(titles(r, "dmarc")).toContain("No rua address");
    expect(titles(r, "dmarc")).toContain('Subdomains have a weaker policy ("sp=none")');
    expect(section(r, "dmarc").points).toBe(42);
  });

  it("gives no DMARC points for several DMARC records or a broken record", async () => {
    mockDns({ ...good, txt: { ...good.txt, "_dmarc.good.example": ["v=DMARC1; p=reject", "v=DMARC1; p=none"] } });
    expect(section(await check("good.example"), "dmarc").points).toBe(0);
    mockDns({ ...good, txt: { ...good.txt, "_dmarc.good.example": ["v=DMARC1; p=block"] } });
    expect(section(await check("good.example"), "dmarc").points).toBe(0);
  });

  it("adds DKIM to the score when a selector is given", async () => {
    mockDns({ ...good, txt: { ...good.txt, "google._domainkey.good.example": [txtOf("github-dkim-google")] } });
    const report = buildReport(await check("good.example", "google"));
    expect(report.sections.map((s) => s.id)).toEqual(["spf", "dmarc", "dkim"]);
    expect(report.sections[2].points).toBe(20);
    expect(report.score).toBe(100);
    expect(report.notes.map((n) => n.title)).not.toContain("DKIM not checked");
  });

  it("gives a 1024-bit DKIM key fewer points", async () => {
    mockDns({ ...good, txt: { ...good.txt, "s1._domainkey.good.example": [txtOf("github-dkim-selector1")] } });
    expect(section(await check("good.example", "s1"), "dkim").points).toBe(18);
  });

  it("gives no DKIM points for a missing selector or a revoked key", async () => {
    mockDns(good);
    expect(section(await check("good.example", "none"), "dkim").points).toBe(0);
    mockDns({ ...good, txt: { ...good.txt, "old._domainkey.good.example": ["v=DKIM1; p="] } });
    const r = await check("good.example", "old");
    expect(section(r, "dkim").points).toBe(0);
    expect(titles(r, "dkim")).toContain("The DKIM key is revoked");
  });

  it("scales the score over the sections that were checked", async () => {
    mockDns({ ...good, txt: { ...good.txt, "_dmarc.good.example": [] } });
    // SPF 30 of 30, DMARC 0 of 50 => 30/80
    expect(buildReport(await check("good.example")).score).toBe(38);
  });

  it("maps scores to grades at the boundaries", async () => {
    // 30 SPF + 45 DMARC = 75 of 80 -> 94 A; quarantine: 30 + 32 = 62 of 80 -> 78 B
    mockDns({ ...good, txt: { ...good.txt, "_dmarc.good.example": ["v=DMARC1; p=quarantine; rua=mailto:d@good.example"] } });
    expect(buildReport(await check("good.example"))).toMatchObject({ score: 78, grade: "B" });
    // ~all costs 5: 25 + 32 = 57 of 80 -> 71 C
    mockDns({ ...good, txt: { ...good.txt, "good.example": ["v=spf1 ~all"], "_dmarc.good.example": ["v=DMARC1; p=quarantine; rua=mailto:d@good.example"] } });
    expect(buildReport(await check("good.example"))).toMatchObject({ score: 71, grade: "C" });
  });
});

function txtOf(name: string): string {
  const data = (fixture(name) as { Answer: { type: number; data: string }[] }).Answer.filter((a) => a.type === 16)[0].data;
  return joinTxt(data);
}

describe("domains that do not send mail", () => {
  it("flags a domain with a null MX and SPF -all, like example.com", async () => {
    mockDns({ txt: { "parked.example": ["v=spf1 -all"], "_dmarc.parked.example": ["v=DMARC1; p=reject;"] }, mx: { "parked.example": ["."] } });
    const report = buildReport(await check("parked.example"));
    expect(report.noMail).toBe(true);
    expect(report.notes.map((n) => n.title)).toEqual(expect.arrayContaining(["Null MX record", "This domain does not appear to send mail"]));
    expect(report.score).toBe(94);
  });

  it("flags a domain with no MX and no SPF, and suggests the NCSC records for it", async () => {
    mockDns({});
    const r = await check("empty.example");
    const report = buildReport(r);
    expect(report.noMail).toBe(true);
    expect(report.notes.map((n) => n.title)).toContain("No MX records");
    expect(section(r, "spf").findings[0].fix).toMatch(/v=spf1 -all/);
    expect(section(r, "dmarc").findings[0].fix).toMatch(/p=reject/);
  });

  it("does not flag a domain that has MX records", async () => {
    mockDns(good);
    expect(buildReport(await check("good.example")).noMail).toBe(false);
  });
});
