# Email spoofing checker

**Live site:** https://email-spoofing-checker.vercel.app

Check whether a domain is protected against email spoofing. Enter a domain and, optionally, a DKIM selector. The checker reads the domain's SPF, DMARC and DKIM records from DNS, validates them, and gives a grade with plain-English fixes based on the [NCSC email security and anti-spoofing guidance](https://www.ncsc.gov.uk/collection/email-security-and-anti-spoofing).

Built with React, TypeScript and [GOV.UK Frontend](https://frontend.design-system.service.gov.uk/) styles. It is an independent portfolio project, not an NCSC service, and not affiliated with the NCSC, GOV.UK or Cloudflare.

## What it checks

| Record | Where it is read | What is checked |
| --- | --- | --- |
| SPF | TXT records at the domain | Exactly one record, syntax of every term, the ending (`-all`, `~all`, `?all`, `+all`), the 10 DNS lookup limit (following `include` and `redirect`), include targets that do not exist or have no SPF record, record size (NCSC: 450 bytes or fewer) |
| DMARC | TXT records at `_dmarc.` + domain | Exactly one record, `p`, `sp`, `pct`, `rua` and `ruf` addresses, `adkim` and `aspf`, unknown or repeated tags |
| DKIM | TXT records at selector.`_domainkey.` + domain | Whether a key is published, key type, revoked key (empty `p=`), estimated RSA key size, testing flag |
| MX | MX records at the domain | Used to spot domains that do not receive mail, including a null MX (`0 .`) |

Other behaviour:

- You can paste a web address or an email address; the domain is taken from it. Internationalised domains are converted to punycode.
- DNS is read through [Cloudflare DNS-over-HTTPS](https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/) (`https://cloudflare-dns.com/dns-query`, JSON format). It needs no key. CORS was checked: it answers with `access-control-allow-origin: *`, so the browser calls it directly and no server is needed.
- Each result shows when the check ran, in UTC.
- **Domain does not send mail**: if the domain has no MX records (or a null MX) and its SPF is `v=spf1 -all` or missing, the page says it does not appear to send mail and explains the NCSC advice for such domains: publish `v=spf1 -all` and a DMARC record with `p=reject`.
- **Domain does not exist**: reported separately from "no records".
- **Errors**: DNS service errors, network failures and timeouts (10 seconds) show an error with **Try again**. No result is shown, because a result from missing data would be misleading. There is no cached fallback, because showing old DNS records as if they were current could mislead.

## How the grade is worked out

Points are given per record and scaled to 100.

| Record | Maximum | Points for |
| --- | ---: | --- |
| SPF | 30 | one valid record (10), the ending: `-all` 15, `~all` 10, redirect 10, none or `?all` 3, `+all` 0; DNS lookups within the limit of 10 (5) |
| DMARC | 50 | one valid record (5), policy: reject 40, quarantine 22, none 8, reduced when `pct` is below 100; a `rua` address (5); 3 points off if `sp` is weaker than `p` |
| DKIM (only with a selector) | 20 | a published key that is not revoked (15), plus up to 5 for key size (2048 bits or more, or Ed25519: 5) |

Grades: A 90 or more, B 75 to 89, C 60 to 74, D 40 to 59, E 20 to 39, F below 20.

The advice follows the NCSC guidance: start DMARC at `p=none` to collect reports, move to `quarantine`, then to `reject`; every domain, including parked ones, should have DMARC; list all legitimate senders in SPF. The grade is a guide based on published records. It cannot tell whether outgoing mail is really signed or delivered.

## Accessibility

- Skip link, landmarks, one `h1`, labels and hints on both fields.
- GOV.UK error summary that takes focus after an invalid submit, with links that move focus to the field. The page title starts with "Error:" when there are errors.
- After a check, focus moves to the results heading. A live region announces loading and completion.
- Findings use a text label ("Good", "Needs attention", "Problem", "Information"), not colour alone.

## Tech

React 19, TypeScript (strict), Vite 8, Vitest, Testing Library, axe-core, jsdom, ESLint 9, GitHub Actions CI (lint, typecheck, tests, build). GDS Transport is licensed for GOV.UK only, so the Arial fallback is used.

- `src/lib/txt.ts`: reads DNS-over-HTTPS JSON, joins split TXT strings, reads MX and null MX.
- `src/lib/domain.ts`: cleans and validates the domain and selector.
- `src/lib/spf.ts`, `dmarc.ts`, `dkim.ts`: parsers and validators; `spf.ts` also counts DNS lookups through includes.
- `src/lib/dns.ts`, `check.ts`: lookups and the overall check.
- `src/lib/score.ts`: points, grade and findings.
- `tests/fixtures/`: real Cloudflare answers saved on 15 December 2026 (gov.uk, bbc.co.uk, nhs.uk, github.com, example.com and a domain that does not exist).

## Run it locally

Node 20.9 or newer.

```bash
git clone https://github.com/ottonielmorais2008-rgb/email-spoofing-checker.git
cd email-spoofing-checker
npm install
npm run dev
```

Scripts: `npm run dev`, `npm run build`, `npm run preview`, `npm test`, `npm run typecheck`, `npm run lint`.

## Tests

`npm test` runs **162 tests** in 6 files, all passing when this README was written. No test calls the real DNS service.

| File | Tests | Covers |
| --- | ---: | --- |
| `tests/txt.test.ts` | 14 | Joining TXT strings, real Cloudflare answers including a DKIM record behind a CNAME, NXDOMAIN, MX sorting, null MX |
| `tests/domain.test.ts` | 35 | Domain and selector cleaning and validation, web addresses, email addresses, punycode |
| `tests/spf.test.ts` | 31 | Finding SPF records, valid records and NCSC examples, syntax errors, warnings, lookup counting through includes and redirect, loops, missing targets |
| `tests/dmarc-dkim.test.ts` | 30 | Real DMARC records, tag errors, multiple records, real 1024-bit and 2048-bit DKIM keys, revoked keys, Ed25519 |
| `tests/check-score.test.ts` | 27 | Running a check against a fake DNS zone, missing domains, failures, points, grades, the no-mail case |
| `tests/app.test.tsx` | 25 | The page in jsdom: validation, results, DKIM selector, loading, not found, DNS errors and retry, focus, plus 8 axe-core checks (empty form, errors, loading, strong domain with DKIM, weak domain, not found, DNS error, parked domain) |

Also run and passing: `tsc --noEmit`, `eslint .` and `vite build`.

### Live accessibility check

On 16 December 2026, axe-core 4.14.1 was run in headless Chrome against the deployed site, with the WCAG 2.0 and 2.1 A and AA rules and best-practice rules. **14 states, 0 violations and 0 items needing review:**

1. empty form
2. validation error: empty domain
3. validation error: invalid domain
4. good domain: gov.uk, no DKIM selector
5. github.com, DMARC quarantine
6. DKIM selector: github.com with `selector1`
7. DKIM selector that does not exist
8. domain that does not send mail: example.com
9. domain that does not exist
10. weak domain (simulated records: `+all` and `p=none`)
11. DNS service error (simulated HTTP 503)
12. DNS service unreachable (simulated network failure)
13. loading (requests held open)
14. 375 px mobile screen, github.com with DKIM and the records open

The real DNS lookups in this run all answered 200 with `access-control-allow-origin: *`. The weak domain and the two DNS failures were simulated by intercepting the DNS requests.

### Not yet tested

- Manual testing with a screen reader.
- Real phones and tablets, and browsers other than Chrome.
- Zoom, text spacing and forced-colours mode.
- Colour contrast in the unit tests (jsdom has no layout).
- DNSSEC validation, DMARC records inherited from a parent domain, and SPF macros other than `%{d}`.
- Whether the advice matches what a mail receiver actually does with a message.
- Usability testing with real users.

## Data and licence

DNS data comes from public DNS through Cloudflare's resolver. Guidance is from the [NCSC](https://www.ncsc.gov.uk/collection/email-security-and-anti-spoofing). Styles follow GOV.UK Frontend (MIT). Source code: [MIT](LICENSE).
