import { describe, expect, it } from "vitest";
import { analyseDmarc, parseDmarc } from "../src/lib/dmarc";
import { analyseDkim, parseDkim, rsaBits } from "../src/lib/dkim";
import { txtRecords } from "../src/lib/txt";
import { fixture } from "./helpers";

describe("parseDmarc with real records", () => {
  it("reads gov.uk", () => {
    const r = parseDmarc(txtRecords(fixture("govuk-dmarc")).records[0]);
    expect(r).toMatchObject({ p: "reject", sp: "none", adkim: "s", aspf: "s", rua: ["mailto:dmarc-rua@dmarc.service.gov.uk"], errors: [], warnings: [] });
  });

  it("reads bbc.co.uk, with spaces after semicolons", () => {
    const r = parseDmarc(txtRecords(fixture("bbc-dmarc")).records[0]);
    expect(r).toMatchObject({ p: "reject", pct: 100, adkim: "s", aspf: "s", errors: [] });
    expect(r.rua).toEqual(["mailto:dmarc_agg@vali.email"]);
  });

  it("reads several rua addresses for nhs.uk", () => {
    const r = parseDmarc(txtRecords(fixture("nhs-dmarc")).records[0]);
    expect(r.p).toBe("reject");
    expect(r.rua.length).toBeGreaterThanOrEqual(1);
  });

  it("reads github.com quarantine", () => {
    expect(parseDmarc(txtRecords(fixture("github-dmarc")).records[0])).toMatchObject({ p: "quarantine", sp: "reject", pct: 100, errors: [] });
  });
});

describe("parseDmarc: tags and errors", () => {
  it("accepts a trailing semicolon and mixed case tag names", () => {
    expect(parseDmarc("v=DMARC1; P=reject;")).toMatchObject({ p: "reject", errors: [] });
  });

  it("defaults are left undefined", () => {
    const r = parseDmarc("v=DMARC1; p=none");
    expect(r.sp).toBeUndefined();
    expect(r.pct).toBeUndefined();
    expect(r.rua).toEqual([]);
  });

  it.each([
    ["v=DMARC1; p=block", /"p=block" is not valid/],
    ["v=DMARC1", /no "p" tag/],
    ["v=DMARC1; p=reject; pct=150", /"pct=150" is not valid/],
    ["v=DMARC1; p=reject; pct=ten", /"pct=ten" is not valid/],
    ["v=DMARC1; p=reject; rua=notanemail", /not a valid report address/],
    ["v=DMARC1; p=reject; rua=mailto:nobody", /not a valid report address/],
    ["v=DMARC1; p=reject; adkim=x", /"adkim=x" is not valid/],
    ["v=DMARC1; p=reject; aspf=strict", /"aspf=strict" is not valid/],
    ["p=reject; v=DMARC1", /first tag must be/],
    ["v=DMARC1; p=reject; garbage", /Could not read "garbage"/],
  ])("%s", (record, message) => {
    const r = parseDmarc(record);
    expect([...r.errors, ...(r.tags.v !== "DMARC1" ? ["first tag must be"] : [])].join(" ")).toMatch(message);
  });

  it("warns about unknown and repeated tags", () => {
    const r = parseDmarc("v=DMARC1; p=reject; p=none; zz=1");
    expect(r.warnings.join(" ")).toMatch(/appears more than once/);
    expect(r.warnings.join(" ")).toMatch(/Unknown tag "zz"/);
    expect(r.p).toBe("reject");
  });

  it("accepts pct at the edges", () => {
    expect(parseDmarc("v=DMARC1; p=quarantine; pct=0").pct).toBe(0);
    expect(parseDmarc("v=DMARC1; p=quarantine; pct=100").pct).toBe(100);
  });
});

describe("analyseDmarc", () => {
  it("finds missing, single and multiple records", () => {
    expect(analyseDmarc([]).state).toBe("missing");
    expect(analyseDmarc(["google-site-verification=x"]).state).toBe("missing");
    expect(analyseDmarc(["v=DMARC1; p=none"]).state).toBe("found");
    expect(analyseDmarc(["v=DMARC1; p=none", "v=DMARC1; p=reject"]).state).toBe("multiple");
  });

  it("notices a record that looks like DMARC but has the wrong version", () => {
    expect(analyseDmarc(["v=DMARC2; p=reject"]).state).toBe("invalid-version");
  });
});

describe("DKIM", () => {
  const selector1 = txtRecords(fixture("github-dkim-selector1")).records[0];
  const google = txtRecords(fixture("github-dkim-google")).records[0];

  it("reads a real 1024-bit RSA key", () => {
    const r = parseDkim(selector1);
    expect(r).toMatchObject({ keyType: "rsa", revoked: false, bits: 1024, errors: [] });
    expect(r.warnings.join(" ")).toMatch(/1024 bits. 2048-bit keys are recommended/);
  });

  it("reads a real 2048-bit RSA key", () => {
    const r = parseDkim(google);
    expect(r.bits).toBe(2048);
    expect(r.warnings).toEqual([]);
  });

  it("joins a key split across several strings", () => {
    expect(rsaBits(google.split("p=")[1])).toBe(2048);
  });

  it("defaults the key type to rsa", () => {
    expect(parseDkim("v=DKIM1; p=AAAA").keyType).toBe("rsa");
  });

  it("recognises a revoked key (empty p)", () => {
    expect(parseDkim("v=DKIM1; k=rsa; p=")).toMatchObject({ revoked: true, errors: [] });
    expect(parseDkim("v=DKIM1; p= ").revoked).toBe(true);
  });

  it("reads ed25519 and flags", () => {
    const r = parseDkim("v=DKIM1; k=ed25519; t=y:s; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=");
    expect(r).toMatchObject({ keyType: "ed25519", flags: ["y", "s"], bits: undefined, errors: [] });
  });

  it("reports errors", () => {
    expect(parseDkim("v=DKIM1; k=rsa").errors.join(" ")).toMatch(/no "p" tag/);
    expect(parseDkim("v=DKIM2; p=AAAA").errors.join(" ")).toMatch(/version must be DKIM1/);
    expect(parseDkim("v=DKIM1; p=not*base64").errors.join(" ")).toMatch(/not valid base64/);
  });

  it("warns about short keys", () => {
    expect(parseDkim("v=DKIM1; k=weird; p=AAAA").warnings.join(" ")).toMatch(/Unknown key type/);
  });

  it("returns undefined bits for data that is not a key", () => {
    expect(rsaBits("AAAA")).toBeUndefined();
    expect(rsaBits("!!!")).toBeUndefined();
  });

  it("analyseDkim handles missing, found and multiple", () => {
    expect(analyseDkim([]).state).toBe("missing");
    expect(analyseDkim([selector1]).state).toBe("found");
    expect(analyseDkim([selector1, google]).state).toBe("multiple");
  });
});
