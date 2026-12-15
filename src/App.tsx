import { useEffect, useRef, useState, type FormEvent } from "react";
import { DomainNotFound, explainFailure, isAbort, runCheck, type CheckResult } from "./lib/check";
import { normaliseDomain, normaliseSelector } from "./lib/domain";
import { buildReport, type Finding, type Report } from "./lib/score";

export const SERVICE = "Email spoofing checker";
const REPO_URL = "https://github.com/ottonielmorais2008-rgb/email-spoofing-checker";
const NCSC_URL = "https://www.ncsc.gov.uk/collection/email-security-and-anti-spoofing";

type State =
  | { phase: "idle" }
  | { phase: "loading"; domain: string }
  | { phase: "done"; result: CheckResult; report: Report }
  | { phase: "notfound"; domain: string }
  | { phase: "error"; domain: string; selector?: string; reason: string };

interface FieldErrors {
  domain?: string;
  selector?: string;
}

const LEVEL_LABEL: Record<Finding["level"], string> = { good: "Good", warning: "Needs attention", problem: "Problem", info: "Information" };
const LEVEL_COLOUR: Record<Finding["level"], string> = { good: "green", warning: "yellow", problem: "red", info: "blue" };

function Tag({ level }: { level: Finding["level"] }) {
  return <strong className={`govuk-tag govuk-tag--${LEVEL_COLOUR[level]}`}>{LEVEL_LABEL[level]}</strong>;
}

function FindingItem({ finding }: { finding: Finding }) {
  return (
    <li className="finding">
      <Tag level={finding.level} />
      <p className="govuk-body govuk-!-margin-top-2 govuk-!-margin-bottom-1">
        <strong>{finding.title}</strong>
      </p>
      <p className="govuk-body govuk-!-margin-bottom-1">{finding.detail}</p>
      {finding.fix && (
        <p className="govuk-body govuk-!-margin-bottom-0">
          <strong>What to do:</strong> {finding.fix}
        </p>
      )}
    </li>
  );
}

function RecordBlock({ label, records }: { label: string; records: string[] }) {
  return (
    <>
      <h3 className="govuk-heading-s govuk-!-margin-bottom-1">{label}</h3>
      {records.length === 0 ? (
        <p className="govuk-body">No TXT records.</p>
      ) : (
        <ul className="govuk-list record-list">
          {records.map((r, i) => (
            <li key={i}>
              <code>{r}</code>
            </li>
          ))}
        </ul>
      )}
    </>
  );
}

function Results({ result, report }: { result: CheckResult; report: Report }) {
  return (
    <section aria-labelledby="result-heading" className="result" data-testid="result">
      <h2 className="govuk-heading-l" id="result-heading" tabIndex={-1}>
        Results for {result.domain}
      </h2>

      <div className="score" data-testid="score">
        <p className="govuk-body govuk-!-margin-bottom-1">Overall grade</p>
        <p className="score__grade" data-testid="grade">
          {report.grade}
        </p>
        <p className="govuk-body">
          Score: <strong>{report.score} out of 100</strong>
        </p>
      </div>
      <p className="govuk-body-s">
        The grade is a guide based on the published DNS records and the NCSC guidance. It does not test whether mail is actually signed or delivered.
        {!result.selector && " DKIM was not checked, so the score covers SPF and DMARC only."}
      </p>

      {report.notes.length > 0 && (
        <ul className="govuk-list findings" data-testid="notes">
          {report.notes.map((n) => (
            <FindingItem finding={n} key={n.title} />
          ))}
        </ul>
      )}

      {report.sections.map((s) => (
        <section aria-labelledby={`section-${s.id}`} key={s.id} data-testid={`section-${s.id}`}>
          <h3 className="govuk-heading-m" id={`section-${s.id}`}>
            {s.title}: {s.points} of {s.max} points
          </h3>
          <ul className="govuk-list findings">
            {s.findings.map((f, i) => (
              <FindingItem finding={f} key={i} />
            ))}
          </ul>
        </section>
      ))}

      <details className="govuk-details">
        <summary className="govuk-details__summary">
          <span className="govuk-details__summary-text">Show the DNS records found</span>
        </summary>
        <div className="govuk-details__text">
          <RecordBlock label={`TXT records at ${result.domain}`} records={result.raw.spf} />
          <RecordBlock label={`TXT records at _dmarc.${result.domain}`} records={result.raw.dmarc} />
          {result.selector && <RecordBlock label={`TXT records at ${result.selector}._domainkey.${result.domain}`} records={result.raw.dkim ?? []} />}
          <h3 className="govuk-heading-s govuk-!-margin-bottom-1">MX records at {result.domain}</h3>
          {result.mx.hosts.length === 0 ? (
            <p className="govuk-body">No MX records.</p>
          ) : (
            <ul className="govuk-list">
              {result.mx.hosts.map((h) => (
                <li key={`${h.preference}-${h.host}`}>
                  {h.preference} {h.host || "(null MX)"}
                </li>
              ))}
            </ul>
          )}
        </div>
      </details>

      <p className="govuk-body-s data-note" data-testid="checked-at">
        Checked with Cloudflare DNS over HTTPS at {formatCheckedAt(result.checkedAt)}. DNS answers can be cached, so a recent change may take a while to appear.
      </p>
    </section>
  );
}

const MONTHS = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];

/** "15 December 2026, 16:20 UTC" from an ISO string, read in UTC so the viewer's time zone does not matter. */
export function formatCheckedAt(iso: string): string {
  const d = new Date(iso);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getUTCDate()} ${MONTHS[d.getUTCMonth()]} ${d.getUTCFullYear()}, ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())} UTC`;
}

export function App() {
  const [domainInput, setDomainInput] = useState("");
  const [selectorInput, setSelectorInput] = useState("");
  const [errors, setErrors] = useState<FieldErrors>({});
  const [state, setState] = useState<State>({ phase: "idle" });
  const summaryRef = useRef<HTMLDivElement>(null);
  const resultRef = useRef<HTMLDivElement>(null);
  const controller = useRef<AbortController | null>(null);
  const submitted = useRef(0);
  const errorList = [errors.domain && { id: "domain", text: errors.domain }, errors.selector && { id: "selector", text: errors.selector }].filter(Boolean) as { id: string; text: string }[];

  useEffect(() => {
    document.title = errorList.length > 0 ? `Error: ${SERVICE}` : SERVICE;
  });

  useEffect(() => () => controller.current?.abort(), []);

  // Move focus to the error summary, or to the results once they arrive.
  useEffect(() => {
    if (submitted.current === 0) return;
    if (errorList.length > 0) summaryRef.current?.focus();
  }, [errors]);

  useEffect(() => {
    if (state.phase === "done" || state.phase === "notfound" || state.phase === "error") resultRef.current?.querySelector<HTMLElement>("h2")?.focus();
  }, [state]);

  async function check(domain: string, selector?: string) {
    controller.current?.abort();
    const c = new AbortController();
    controller.current = c;
    setState({ phase: "loading", domain });
    try {
      const result = await runCheck({ domain, selector }, c.signal);
      if (c.signal.aborted) return;
      setState({ phase: "done", result, report: buildReport(result) });
    } catch (error) {
      if (c.signal.aborted || isAbort(error)) return;
      if (error instanceof DomainNotFound) setState({ phase: "notfound", domain });
      else setState({ phase: "error", domain, selector, reason: explainFailure(error) });
    }
  }

  function onSubmit(e: FormEvent) {
    e.preventDefault();
    submitted.current += 1;
    const d = normaliseDomain(domainInput);
    const s = normaliseSelector(selectorInput);
    const next: FieldErrors = {};
    if (!d.ok) next.domain = d.error;
    if (!s.ok) next.selector = s.error;
    setErrors(next);
    if (Object.keys(next).length > 0 || !d.domain) {
      controller.current?.abort();
      setState({ phase: "idle" });
      summaryRef.current?.focus();
      return;
    }
    void check(d.domain, s.selector);
  }

  const status =
    state.phase === "loading"
      ? `Checking ${state.domain}.`
      : state.phase === "done"
        ? `Results for ${state.result.domain} ready. Grade ${state.report.grade}, score ${state.report.score} out of 100.`
        : state.phase === "notfound"
          ? `The domain ${state.domain} does not exist.`
          : state.phase === "error"
            ? "The check could not be completed."
            : "";

  return (
    <>
      <a href="#main-content" className="govuk-skip-link">
        Skip to main content
      </a>
      <header className="site-header">
        <div className="govuk-width-container">
          <p className="site-header__name">{SERVICE}</p>
        </div>
      </header>

      <div className="govuk-width-container">
        <main className="govuk-main-wrapper" id="main-content" tabIndex={-1}>
          <div className="govuk-phase-banner">
            <p className="govuk-phase-banner__content">
              <strong className="govuk-tag govuk-phase-banner__content__tag">Independent</strong>
              <span className="govuk-phase-banner__text">
                A portfolio project that reads public DNS records. It is not an NCSC service and is not affiliated with the NCSC or GOV.UK.
              </span>
            </p>
          </div>

          <div className="govuk-grid-row">
            <div className="govuk-grid-column-two-thirds">
              <p role="status" className="govuk-visually-hidden">
                {status}
              </p>

              {errorList.length > 0 && (
                <div className="govuk-error-summary" data-module="govuk-error-summary" data-testid="error-summary" ref={summaryRef} tabIndex={-1}>
                  <div role="alert">
                    <h2 className="govuk-error-summary__title">There is a problem</h2>
                    <div className="govuk-error-summary__body">
                      <ul className="govuk-list govuk-error-summary__list">
                        {errorList.map((e) => (
                          <li key={e.id}>
                            <a
                              href={`#${e.id}`}
                              onClick={(ev) => {
                                ev.preventDefault();
                                document.getElementById(e.id)?.focus();
                              }}
                            >
                              {e.text}
                            </a>
                          </li>
                        ))}
                      </ul>
                    </div>
                  </div>
                </div>
              )}

              <h1 className="govuk-heading-xl">Email spoofing checker</h1>
              <p className="govuk-body-l">
                Check whether a domain is protected against email spoofing. The checker reads the domain&apos;s SPF and DMARC records, and a DKIM key if you
                know its selector, then suggests fixes based on the NCSC email security and anti-spoofing guidance.
              </p>

              <form onSubmit={onSubmit} noValidate>
                <div className={`govuk-form-group${errors.domain ? " govuk-form-group--error" : ""}`}>
                  <label className="govuk-label govuk-label--m" htmlFor="domain">
                    Domain name
                  </label>
                  <div id="domain-hint" className="govuk-hint">
                    For example, example.co.uk. You can also paste a web address or an email address.
                  </div>
                  {errors.domain && (
                    <p id="domain-error" className="govuk-error-message">
                      <span className="govuk-visually-hidden">Error:</span> {errors.domain}
                    </p>
                  )}
                  <input
                    className={`govuk-input govuk-!-width-two-thirds${errors.domain ? " govuk-input--error" : ""}`}
                    id="domain"
                    name="domain"
                    type="text"
                    spellCheck={false}
                    autoCapitalize="none"
                    autoCorrect="off"
                    autoComplete="off"
                    value={domainInput}
                    onChange={(e) => setDomainInput(e.target.value)}
                    aria-describedby={`domain-hint${errors.domain ? " domain-error" : ""}`}
                  />
                </div>

                <div className={`govuk-form-group${errors.selector ? " govuk-form-group--error" : ""}`}>
                  <label className="govuk-label govuk-label--m" htmlFor="selector">
                    DKIM selector (optional)
                  </label>
                  <div id="selector-hint" className="govuk-hint">
                    For example, selector1 or google. Your email provider can tell you the selector. Leave blank to skip DKIM.
                  </div>
                  {errors.selector && (
                    <p id="selector-error" className="govuk-error-message">
                      <span className="govuk-visually-hidden">Error:</span> {errors.selector}
                    </p>
                  )}
                  <input
                    className={`govuk-input govuk-input--width-10${errors.selector ? " govuk-input--error" : ""}`}
                    id="selector"
                    name="selector"
                    type="text"
                    spellCheck={false}
                    autoCapitalize="none"
                    autoCorrect="off"
                    autoComplete="off"
                    value={selectorInput}
                    onChange={(e) => setSelectorInput(e.target.value)}
                    aria-describedby={`selector-hint${errors.selector ? " selector-error" : ""}`}
                  />
                </div>

                <button type="submit" className="govuk-button" data-module="govuk-button" disabled={state.phase === "loading"} aria-disabled={state.phase === "loading"}>
                  {state.phase === "loading" ? "Checking…" : "Check domain"}
                </button>
              </form>

              {state.phase === "loading" && (
                <p className="govuk-body loading-text" data-testid="loading">
                  Checking {state.domain}…
                </p>
              )}

              <div ref={resultRef}>
                {state.phase === "done" && <Results result={state.result} report={state.report} />}

                {state.phase === "notfound" && (
                  <section className="result" data-testid="notfound">
                    <h2 className="govuk-heading-l" tabIndex={-1}>
                      Domain not found
                    </h2>
                    <p className="govuk-body">
                      The domain <strong>{state.domain}</strong> does not exist in DNS. Check the spelling and try again.
                    </p>
                  </section>
                )}

                {state.phase === "error" && (
                  <section className="result" data-testid="error">
                    <h2 className="govuk-heading-l" tabIndex={-1}>
                      The check could not be completed
                    </h2>
                    <div className="govuk-notification-banner" role="region" aria-labelledby="error-banner-title">
                      <div className="govuk-notification-banner__header">
                        <h3 className="govuk-notification-banner__title" id="error-banner-title">
                          Important
                        </h3>
                      </div>
                      <div className="govuk-notification-banner__content">
                        <p className="govuk-body">
                          The DNS records for <strong>{state.domain}</strong> could not be read because {state.reason}. No result is shown, because a result
                          based on missing data would be misleading.
                        </p>
                        <button type="button" className="govuk-button govuk-button--secondary govuk-!-margin-bottom-0" onClick={() => void check(state.domain, state.selector)}>
                          Try again
                        </button>
                      </div>
                    </div>
                  </section>
                )}
              </div>

              <details className="govuk-details govuk-!-margin-top-8">
                <summary className="govuk-details__summary">
                  <span className="govuk-details__summary-text">How the grade is worked out</span>
                </summary>
                <div className="govuk-details__text">
                  <p className="govuk-body">Points are given for three records, then scaled to 100:</p>
                  <ul className="govuk-list govuk-list--bullet">
                    <li>SPF, up to 30 points: one valid record, how strict the ending is (-all scores most), and staying within 10 DNS lookups.</li>
                    <li>DMARC, up to 50 points: a valid record, the policy (reject scores most, then quarantine, then none), pct, a rua report address, and the subdomain policy.</li>
                    <li>DKIM, up to 20 points, only if you enter a selector: a published key that is not revoked, and its size.</li>
                  </ul>
                  <p className="govuk-body">Grades: A 90 or more, B 75 to 89, C 60 to 74, D 40 to 59, E 20 to 39, F below 20.</p>
                  <p className="govuk-body">
                    Guidance:{" "}
                    <a className="govuk-link" href={NCSC_URL}>
                      NCSC email security and anti-spoofing
                    </a>
                    .
                  </p>
                </div>
              </details>
            </div>
          </div>
        </main>
      </div>

      <footer className="govuk-footer">
        <div className="govuk-width-container">
          <div className="govuk-footer__meta">
            <div className="govuk-footer__meta-item govuk-footer__meta-item--grow">
              <h2 className="govuk-visually-hidden">Support links</h2>
              <ul className="govuk-footer__inline-list">
                <li className="govuk-footer__inline-list-item">
                  <a className="govuk-footer__link" href={REPO_URL}>
                    Source code
                  </a>
                </li>
                <li className="govuk-footer__inline-list-item">
                  <a className="govuk-footer__link" href={NCSC_URL}>
                    NCSC guidance
                  </a>
                </li>
              </ul>
              <p className="govuk-body-s govuk-!-margin-bottom-0">
                DNS lookups use the Cloudflare public DNS resolver. An independent project, not affiliated with the NCSC, GOV.UK or Cloudflare. Styled with
                GOV.UK Frontend (MIT).
              </p>
            </div>
          </div>
        </div>
      </footer>
    </>
  );
}
