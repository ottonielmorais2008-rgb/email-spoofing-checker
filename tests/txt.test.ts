import { describe, expect, it } from "vitest";
import { isNullMx, joinTxt, mxRecords, txtRecords } from "../src/lib/txt";
import { fixture } from "./helpers";

describe("joinTxt", () => {
  it("removes the quotes around a single string", () => {
    expect(joinTxt('"v=spf1 -all"')).toBe("v=spf1 -all");
  });

  it("joins the pieces of a long record, as DKIM keys are published", () => {
    expect(joinTxt('"v=DKIM1; k=rsa; p=AAAA" "BBBB"')).toBe("v=DKIM1; k=rsa; p=AAAABBBB");
  });

  it("unescapes quotes and backslashes", () => {
    expect(joinTxt('"say \\"hi\\" \\\\ end"')).toBe('say "hi" \\ end');
  });

  it("returns unquoted data unchanged", () => {
    expect(joinTxt("plain")).toBe("plain");
  });
});

describe("txtRecords with real Cloudflare answers", () => {
  it("reads gov.uk TXT records", () => {
    const r = txtRecords(fixture("govuk-txt"));
    expect(r.status).toBe(0);
    expect(r.records).toContain("v=spf1 -all");
    expect(r.truncated).toBe(false);
  });

  it("reads the DMARC record", () => {
    expect(txtRecords(fixture("govuk-dmarc")).records).toEqual(["v=DMARC1;p=reject;sp=none;np=reject;adkim=s;aspf=s;fo=1;rua=mailto:dmarc-rua@dmarc.service.gov.uk"]);
  });

  it("follows a CNAME and returns the TXT record at the end (github selector1)", () => {
    const r = txtRecords(fixture("github-dkim-selector1"));
    expect(r.records).toHaveLength(1);
    expect(r.records[0]).toMatch(/^v=DKIM1; k=rsa; p=MIGf/);
  });

  it("reports NXDOMAIN", () => {
    expect(txtRecords(fixture("nx-txt"))).toEqual({ status: 3, records: [], truncated: false });
  });

  it("ignores answers that are not TXT", () => {
    expect(txtRecords({ Status: 0, Answer: [{ name: "x", type: 5, data: "other." }] }).records).toEqual([]);
  });

  it("rejects answers that are not DNS JSON", () => {
    expect(() => txtRecords(null)).toThrow();
    expect(() => txtRecords({ hello: 1 })).toThrow();
  });
});

describe("mxRecords", () => {
  it("reads and sorts MX hosts by preference", () => {
    const r = mxRecords(fixture("bbc-mx"));
    expect(r.hosts.map((h) => h.host)).toEqual(["cluster1.eu.messagelabs.com", "cluster1a.eu.messagelabs.com"]);
    expect(r.hosts[0].preference).toBe(10);
  });

  it("recognises a null MX (0 .), as example.com publishes", () => {
    const r = mxRecords(fixture("example-mx"));
    expect(r.hosts).toEqual([{ preference: 0, host: "" }]);
    expect(isNullMx(r.hosts)).toBe(true);
  });

  it("does not call an empty list or a real host a null MX", () => {
    expect(isNullMx([])).toBe(false);
    expect(isNullMx([{ preference: 10, host: "mail.example.com" }])).toBe(false);
  });

  it("has no MX for gov.uk", () => {
    expect(mxRecords(fixture("govuk-mx")).hosts).toEqual([]);
  });
});
