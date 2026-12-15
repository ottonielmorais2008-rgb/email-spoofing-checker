import { describe, expect, it } from "vitest";
import { normaliseDomain, normaliseSelector } from "../src/lib/domain";

describe("normaliseDomain", () => {
  it.each([
    ["example.co.uk", "example.co.uk"],
    ["  EXAMPLE.co.uk  ", "example.co.uk"],
    ["example.co.uk.", "example.co.uk"],
    ["https://www.example.co.uk/path?q=1", "www.example.co.uk"],
    ["http://example.com:8080/", "example.com"],
    ["bob@example.com", "example.com"],
    ["bücher.de", "xn--bcher-kva.de"],
    ["xn--bcher-kva.de", "xn--bcher-kva.de"],
    ["a-b.example.org", "a-b.example.org"],
  ])("%s becomes %s", (input, expected) => {
    expect(normaliseDomain(input)).toEqual({ ok: true, domain: expected });
  });

  it.each([
    ["", "Enter a domain"],
    ["   ", "Enter a domain"],
    ["https://", "Enter a domain"],
  ])("%j asks for a domain", (input, error) => {
    expect(normaliseDomain(input)).toEqual({ ok: false, error });
  });

  it.each(["example", "localhost"])("%s is not a full domain", (input) => {
    expect(normaliseDomain(input).error).toBe("Enter a full domain name, like example.co.uk");
  });

  it.each(["-bad.com", "bad-.com", "ex ample.com", "exa_mple.com", "example.c", "example.123", "example..com", "a".repeat(64) + ".com", "192.168.0.1"])("%s is rejected", (input) => {
    expect(normaliseDomain(input).ok).toBe(false);
  });

  it("rejects a domain longer than 253 characters", () => {
    const long = Array(5).fill("a".repeat(60)).join(".") + ".com";
    expect(normaliseDomain(long).error).toBe("Domain must be 253 characters or fewer");
  });
});

describe("normaliseSelector", () => {
  it("accepts an empty selector as 'not given'", () => {
    expect(normaliseSelector("  ")).toEqual({ ok: true });
  });

  it.each([
    ["selector1", "selector1"],
    [" Google ", "google"],
    ["s1-2024", "s1-2024"],
    ["dkim_1", "dkim_1"],
  ])("%s becomes %s", (input, expected) => {
    expect(normaliseSelector(input)).toEqual({ ok: true, selector: expected });
  });

  it.each(["bad selector", "a/b", "-abc", "a..b", "a.b.c", "x".repeat(64)])("%s is rejected", (input) => {
    expect(normaliseSelector(input).ok).toBe(false);
  });
});
