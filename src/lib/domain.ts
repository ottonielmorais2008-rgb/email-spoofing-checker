/** Cleaning and checking what the user types. */

export interface DomainResult {
  ok: boolean;
  /** The domain in lower case, with any scheme, path, trailing dot or email local part removed. */
  domain?: string;
  error?: string;
}

const LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

export function normaliseDomain(input: string): DomainResult {
  let value = input.trim().toLowerCase();
  if (!value) return { ok: false, error: "Enter a domain" };
  value = value.replace(/^[a-z][a-z0-9+.-]*:\/\//, "");
  if (value.includes("@")) value = value.slice(value.lastIndexOf("@") + 1);
  value = value.split(/[/?#]/)[0];
  if (value.includes(":") && !value.startsWith("[")) value = value.split(":")[0];
  value = value.replace(/\.+$/, "");
  if (!value) return { ok: false, error: "Enter a domain" };

  if ([...value].some((ch) => (ch.codePointAt(0) ?? 0) > 127)) {
    try {
      value = new URL(`http://${value}`).hostname;
    } catch {
      return { ok: false, error: "Enter a domain name in the correct format, like example.co.uk" };
    }
  }

  if (value.length > 253) return { ok: false, error: "Domain must be 253 characters or fewer" };
  const labels = value.split(".");
  if (labels.length < 2) return { ok: false, error: "Enter a full domain name, like example.co.uk" };
  if (!labels.every((l) => LABEL.test(l))) return { ok: false, error: "Enter a domain name in the correct format, like example.co.uk" };
  const tld = labels[labels.length - 1];
  if (!/^([a-z]{2,63}|xn--[a-z0-9-]{2,59})$/.test(tld)) return { ok: false, error: "Enter a domain name in the correct format, like example.co.uk" };
  return { ok: true, domain: value };
}

const SELECTOR = /^[a-z0-9_](?:[a-z0-9_.-]{0,61}[a-z0-9_])?$/;

export function normaliseSelector(input: string): { ok: boolean; selector?: string; error?: string } {
  const value = input.trim().toLowerCase();
  if (!value) return { ok: true };
  if (value.length > 63 || !value.split(".").every((l) => SELECTOR.test(l)) || value.split(".").length > 2) {
    return { ok: false, error: "Enter a DKIM selector using only letters, numbers, hyphens and underscores, like selector1" };
  }
  return { ok: true, selector: value };
}
