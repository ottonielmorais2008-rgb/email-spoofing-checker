// @vitest-environment jsdom
import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import axe from "axe-core";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "../src/App";
import { json, mockDns, type FakeZone } from "./helpers";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const strong: FakeZone = {
  txt: {
    "strong.example": ["v=spf1 ip4:192.0.2.0/24 -all", "google-site-verification=abc"],
    "_dmarc.strong.example": ["v=DMARC1; p=reject; rua=mailto:d@strong.example"],
    "s1._domainkey.strong.example": ["v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCxZC/z2cK+2s1f/ktzSDSeFzkfIHrjwtGFsfKMAYvKaXjPVNzKykp"],
  },
  mx: { "strong.example": ["mail.strong.example."] },
};
const weak: FakeZone = { txt: { "weak.example": ["v=spf1 +all"], "_dmarc.weak.example": ["v=DMARC1; p=none"] }, mx: { "weak.example": ["mail.weak.example."] } };

async function submit(domain: string, selector = "") {
  const user = userEvent.setup();
  if (domain) await user.type(screen.getByLabelText("Domain name"), domain);
  if (selector) await user.type(screen.getByLabelText("DKIM selector (optional)"), selector);
  await user.click(screen.getByRole("button", { name: "Check domain" }));
  return user;
}

const result = () => screen.findByTestId("result");

describe("form", () => {
  it("starts with an empty form and no result", () => {
    render(<App />);
    expect(screen.getByRole("heading", { level: 1, name: "Email spoofing checker" })).toBeTruthy();
    expect(screen.queryByTestId("result")).toBeNull();
    expect(document.title).toBe("Email spoofing checker");
  });

  it("asks for a domain when the field is empty and focuses the error summary", async () => {
    render(<App />);
    await submit("");
    const summary = await screen.findByTestId("error-summary");
    expect(within(summary).getByRole("link", { name: "Enter a domain" })).toBeTruthy();
    expect(document.activeElement).toBe(summary);
    expect(document.title).toBe("Error: Email spoofing checker");
    expect(screen.getByLabelText("Domain name").getAttribute("aria-describedby")).toContain("domain-error");
  });

  it("rejects something that is not a domain", async () => {
    render(<App />);
    await submit("bad_domain.com");
    expect((await screen.findByTestId("error-summary")).textContent).toMatch(/correct format/);
  });

  it("rejects a bad DKIM selector", async () => {
    render(<App />);
    await submit("strong.example", "bad selector");
    expect((await screen.findByTestId("error-summary")).textContent).toMatch(/DKIM selector/);
  });

  it("moves focus to the field from the error summary link", async () => {
    render(<App />);
    const user = await submit("");
    await user.click(within(screen.getByTestId("error-summary")).getByRole("link", { name: "Enter a domain" }));
    expect(document.activeElement?.id).toBe("domain");
  });

  it("clears the errors after a valid submit", async () => {
    mockDns(strong);
    render(<App />);
    await submit("");
    await screen.findByTestId("error-summary");
    await submit("strong.example");
    await result();
    expect(screen.queryByTestId("error-summary")).toBeNull();
  });
});

describe("results", () => {
  it("shows a strong domain with grade A and moves focus to the result heading", async () => {
    mockDns(strong);
    render(<App />);
    await submit("strong.example");
    await result();
    expect(screen.getByTestId("grade").textContent).toBe("A");
    expect(screen.getByTestId("score").textContent).toContain("100 out of 100");
    expect(screen.getByRole("heading", { level: 2, name: "Results for strong.example" })).toBe(document.activeElement);
    expect(screen.getByTestId("notes").textContent).toMatch(/DKIM not checked/);
    expect(screen.queryByTestId("section-dkim")).toBeNull();
  });

  it("accepts a pasted web address and lower-cases it", async () => {
    const { calls } = mockDns(strong);
    render(<App />);
    await submit("https://STRONG.example/page");
    await screen.findByRole("heading", { level: 2, name: "Results for strong.example" });
    expect(calls.some((c) => c.includes("name=strong.example&type=TXT"))).toBe(true);
  });

  it("shows a weak domain with problems and fixes", async () => {
    mockDns(weak);
    render(<App />);
    await submit("weak.example");
    await result();
    expect(screen.getByTestId("section-spf").textContent).toContain('Ends in "+all"');
    expect(screen.getByTestId("section-dmarc").textContent).toContain('Policy "none" (monitoring only)');
    expect(screen.getAllByText("What to do:").length).toBeGreaterThan(0);
    expect(["D", "E", "F"]).toContain(screen.getByTestId("grade").textContent);
  });

  it("checks DKIM when a selector is given and lists the record", async () => {
    mockDns(strong);
    render(<App />);
    await submit("strong.example", "S1");
    await result();
    expect(screen.getByTestId("section-dkim").textContent).toContain("DKIM key published");
    expect(screen.queryByText(/DKIM not checked/)).toBeNull();
  });

  it("shows the time of the check in UTC", async () => {
    mockDns(strong);
    render(<App />);
    await submit("strong.example");
    await result();
    expect(screen.getByTestId("checked-at").textContent).toMatch(/Checked with Cloudflare DNS over HTTPS at \d+ \w+ \d{4}, \d{2}:\d{2} UTC/);
  });

  it("shows the loading state while the DNS lookups run", async () => {
    let release: () => void = () => {};
    const gate = new Promise<void>((r) => (release = r));
    vi.stubGlobal("fetch", vi.fn(async () => {
      await gate;
      return json({ Status: 0, Answer: [] });
    }));
    render(<App />);
    await submit("slow.example");
    expect(screen.getByTestId("loading").textContent).toBe("Checking slow.example…");
    expect(screen.getByRole("status").textContent).toBe("Checking slow.example.");
    expect(screen.getByRole("button", { name: "Checking…" }).hasAttribute("disabled")).toBe(true);
    release();
    await result();
    expect(screen.queryByTestId("loading")).toBeNull();
  });

  it("says when a domain does not exist", async () => {
    mockDns({ txt: { "nope.example": { status: 3 } }, mx: { "nope.example": { status: 3 } } });
    render(<App />);
    await submit("nope.example");
    expect((await screen.findByTestId("notfound")).textContent).toMatch(/does not exist in DNS/);
  });

  it("shows an error with Try again when the DNS service fails, then recovers", async () => {
    let down = true;
    mockDns(strong, { fail: () => (down ? json({}, 503) : undefined) });
    render(<App />);
    const user = await submit("strong.example");
    const error = await screen.findByTestId("error");
    expect(error.textContent).toMatch(/could not be read because the DNS service answered with an error \(HTTP 503\)/);
    down = false;
    await user.click(screen.getByRole("button", { name: "Try again" }));
    await result();
    expect(screen.queryByTestId("error")).toBeNull();
  });

  it("shows an error when the DNS service cannot be reached", async () => {
    vi.stubGlobal("fetch", vi.fn(() => Promise.reject(new TypeError("Failed to fetch"))));
    render(<App />);
    await submit("strong.example");
    expect((await screen.findByTestId("error")).textContent).toMatch(/could not be reached/);
  });

  it("shows the no-mail case for a parked domain", async () => {
    mockDns({ txt: { "parked.example": ["v=spf1 -all"] }, mx: { "parked.example": ["."] } });
    render(<App />);
    await submit("parked.example");
    await result();
    expect(screen.getByTestId("notes").textContent).toMatch(/does not appear to send mail/);
    expect(screen.getByTestId("notes").textContent).toMatch(/Null MX/);
  });

  it("lets a newer check replace an older one", async () => {
    mockDns({ ...strong, txt: { ...strong.txt, ...weak.txt }, mx: { ...strong.mx, ...weak.mx } });
    render(<App />);
    await submit("strong.example");
    await screen.findByRole("heading", { level: 2, name: "Results for strong.example" });
    const user = userEvent.setup();
    await user.clear(screen.getByLabelText("Domain name"));
    await submit("weak.example");
    await screen.findByRole("heading", { level: 2, name: "Results for weak.example" });
    expect(screen.queryByRole("heading", { level: 2, name: "Results for strong.example" })).toBeNull();
  });
});

async function runAxe() {
  document.documentElement.lang = "en";
  const r = await axe.run(document, { runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "best-practice"] } });
  return r.violations.map((v) => `${v.id}: ${v.help}`);
}

describe("accessibility (axe-core)", () => {
  it("empty form", async () => {
    render(<App />);
    expect(await runAxe()).toEqual([]);
  });

  it("validation errors", async () => {
    render(<App />);
    await submit("bad domain", "bad selector");
    await screen.findByTestId("error-summary");
    expect(await runAxe()).toEqual([]);
  });

  it("loading", async () => {
    vi.stubGlobal("fetch", vi.fn(() => new Promise<Response>(() => {})));
    render(<App />);
    await submit("slow.example");
    await screen.findByTestId("loading");
    expect(await runAxe()).toEqual([]);
  });

  it("strong domain with DKIM", async () => {
    mockDns(strong);
    render(<App />);
    await submit("strong.example", "s1");
    await result();
    expect(await runAxe()).toEqual([]);
  });

  it("weak domain", async () => {
    mockDns(weak);
    render(<App />);
    await submit("weak.example");
    await result();
    expect(await runAxe()).toEqual([]);
  });

  it("domain not found", async () => {
    mockDns({ txt: { "nope.example": { status: 3 } }, mx: { "nope.example": { status: 3 } } });
    render(<App />);
    await submit("nope.example");
    await screen.findByTestId("notfound");
    expect(await runAxe()).toEqual([]);
  });

  it("DNS error", async () => {
    mockDns(strong, { fail: () => json({}, 500) });
    render(<App />);
    await submit("strong.example");
    await screen.findByTestId("error");
    expect(await runAxe()).toEqual([]);
  });

  it("parked domain", async () => {
    mockDns({ txt: { "parked.example": ["v=spf1 -all"] }, mx: { "parked.example": ["."] } });
    render(<App />);
    await submit("parked.example");
    await result();
    await waitFor(() => expect(screen.getByTestId("notes")).toBeTruthy());
    expect(await runAxe()).toEqual([]);
  });
});
