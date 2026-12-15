import { describe, expect, it } from "vitest";
import { analyseSpf, countSpfLookups, findSpfRecords, parseSpf } from "../src/lib/spf";
import { txtRecords } from "../src/lib/txt";
import { fixture } from "./helpers";

const spfOf = (name: string) => findSpfRecords(txtRecords(fixture(name)).records);

describe("findSpfRecords", () => {
  it("picks the SPF record out of many TXT records", () => {
    expect(spfOf("govuk-txt")).toEqual(["v=spf1 -all"]);
    expect(spfOf("bbc-txt")).toEqual(["v=spf1 ip4:212.58.224.0/19 ip4:132.185.0.0/16 +include:spf.sis.bbc.co.uk +include:spf.messagelabs.com ~all"]);
  });

  it("matches the version case-insensitively and as a whole word", () => {
    expect(findSpfRecords(["V=SPF1 -all", "v=spf10 x", "v=spf1x", "other"])).toEqual(["V=SPF1 -all"]);
  });

  it("reports several SPF records", () => {
    expect(analyseSpf(["v=spf1 -all", "v=spf1 ~all"]).state).toBe("multiple");
    expect(analyseSpf(["nothing"]).state).toBe("missing");
    expect(analyseSpf(["v=spf1 -all"]).state).toBe("found");
  });
});

describe("parseSpf: valid records", () => {
  it("reads -all", () => {
    const r = parseSpf("v=spf1 -all");
    expect(r).toMatchObject({ all: "-", errors: [], warnings: [], lookupTerms: 0 });
  });

  it("reads the NCSC examples", () => {
    expect(parseSpf("v=spf1 include:_spf.google.com ~all")).toMatchObject({ all: "~", lookupTerms: 1, errors: [] });
    expect(parseSpf("v=spf1 include:_spf.google.com ip4:80.88.21.0/20 ~all")).toMatchObject({ all: "~", lookupTerms: 1, errors: [] });
  });

  it("accepts explicit qualifiers, IPv6, a, mx, exists, ptr and redirect", () => {
    const r = parseSpf("v=spf1 +a mx:mail.example.com/24 ip6:2001:db8::/32 exists:%{i}.spf.example.com ptr -all");
    expect(r.errors).toEqual([]);
    expect(r.lookupTerms).toBe(4);
    expect(parseSpf("v=spf1 redirect=_spf.example.com")).toMatchObject({ all: undefined, lookupTerms: 1, errors: [], warnings: [] });
  });

  it("counts lookup terms but not ip4 and ip6", () => {
    expect(parseSpf("v=spf1 ip4:1.2.3.4 ip6:::1 include:a.com a mx ptr exists:b.com -all").lookupTerms).toBe(5);
  });

  it("measures the record size in bytes", () => {
    expect(parseSpf("v=spf1 -all").bytes).toBe(11);
    const big = "v=spf1 " + Array(40).fill("ip4:203.0.113.1").join(" ") + " -all";
    expect(parseSpf(big).warnings.some((w) => /450 bytes/.test(w))).toBe(true);
  });
});

describe("parseSpf: errors", () => {
  it.each([
    ["v=spf1 ip4:300.1.1.1 -all", /not a valid IPv4/],
    ["v=spf1 ip4:1.2.3.4/33 -all", /not a valid IPv4/],
    ["v=spf1 ip6:not-an-address -all", /not a valid IPv6/],
    ["v=spf1 ip6:2001:db8::/129 -all", /not a valid IPv6/],
    ["v=spf1 include: -all", /needs a valid domain/],
    ["v=spf1 include -all", /needs a valid domain/],
    ["v=spf1 include:bad_..x -all", /needs a valid domain/],
    ["v=spf1 foo -all", /Unknown mechanism "foo"/],
    ["v=spf1 -all -all", /more than one "all"/],
    ["v=spf1 all:x", /takes no value/],
  ])("%s", (record, message) => {
    expect(parseSpf(record).errors.join(" ")).toMatch(message);
  });

  it("reports more than 10 lookup terms in the record itself", () => {
    const r = parseSpf("v=spf1 " + Array(11).fill("include:a.com").join(" ") + " -all");
    expect(r.errors.join(" ")).toMatch(/11 terms that need a DNS lookup/);
  });
});

describe("parseSpf: warnings", () => {
  it("warns when there is no all and no redirect", () => {
    expect(parseSpf("v=spf1 ip4:1.2.3.4").warnings.join(" ")).toMatch(/no "all" mechanism/);
  });

  it("warns when all is not last", () => {
    expect(parseSpf("v=spf1 -all ip4:1.2.3.4").warnings.join(" ")).toMatch(/not the last term/);
  });

  it("warns about ptr and about an upper-case version", () => {
    expect(parseSpf("v=spf1 ptr -all").warnings.join(" ")).toMatch(/ptr mechanism is discouraged/);
    expect(parseSpf("V=SPF1 -all").warnings.join(" ")).toMatch(/lower case/);
  });
});

describe("countSpfLookups", () => {
  const zone: Record<string, string[]> = {
    "a.com": ["v=spf1 include:b.com include:c.com -all"],
    "b.com": ["v=spf1 a mx include:c.com -all"],
    "c.com": ["v=spf1 -all"],
    "deep.com": ["v=spf1 include:d1.com -all"],
    "d1.com": ["v=spf1 include:d2.com -all"],
    "d2.com": ["v=spf1 a mx ptr exists:x.com -all"],
    "loop-a.com": ["v=spf1 include:loop-b.com -all"],
    "loop-b.com": ["v=spf1 include:loop-a.com -all"],
    "two.com": ["v=spf1 -all", "v=spf1 ~all"],
    "none.com": ["some other text"],
    "redir.com": ["v=spf1 a mx -all"],
  };
  const resolve = async (name: string) => (name in zone ? { status: 0, records: zone[name] } : { status: 3, records: [] });
  const count = (record: string, domain = "x.com") => countSpfLookups(domain, parseSpf(record), resolve);

  it("counts nothing for a record with only ip4 and all", async () => {
    expect(await count("v=spf1 ip4:1.2.3.4 -all")).toMatchObject({ count: 0, overLimit: false });
  });

  it("counts a, mx, ptr and exists", async () => {
    expect((await count("v=spf1 a mx ptr exists:e.com ip4:1.2.3.4 -all")).count).toBe(4);
  });

  it("follows include and counts the lookups inside, including a repeated include", async () => {
    // include a.com (1) -> b.com (2), and inside b.com: a (3), mx (4), c.com (5); c.com from a.com (6);
    // include b.com (7) -> inside b.com again: a (8), mx (9), c.com (10)
    expect(await count("v=spf1 include:a.com include:b.com -all")).toMatchObject({ count: 10, overLimit: false, problems: [] });
  });

  it("flags more than 10 lookups across includes", async () => {
    const r = await count("v=spf1 include:deep.com include:a.com include:b.com -all");
    expect(r.count).toBeGreaterThan(10);
    expect(r.overLimit).toBe(true);
  });

  it("follows redirect", async () => {
    expect((await count("v=spf1 redirect=redir.com")).count).toBe(3);
  });

  it("reports includes that do not exist, have no SPF record or have two", async () => {
    expect((await count("v=spf1 include:missing.com -all")).problems).toEqual(["missing.com: the domain does not exist"]);
    expect((await count("v=spf1 include:none.com -all")).problems).toEqual(["none.com: has no SPF record"]);
    expect((await count("v=spf1 include:two.com -all")).problems).toEqual(["two.com: has more than one SPF record"]);
  });

  it("detects include loops", async () => {
    expect((await count("v=spf1 include:loop-a.com -all")).problems).toEqual(["loop-a.com: the include chain is too deep or loops"]);
  });

  it("marks the count as incomplete when a lookup fails", async () => {
    const r = await countSpfLookups("x.com", parseSpf("v=spf1 include:a.com -all"), async () => {
      throw new Error("network");
    });
    expect(r).toMatchObject({ count: 1, incomplete: true, problems: ["a.com: could not be looked up"] });
  });

  it("does not follow macros it cannot expand", async () => {
    const r = await count("v=spf1 exists:%{i}.spf.example.com -all");
    expect(r).toMatchObject({ count: 1, incomplete: false });
  });
});
