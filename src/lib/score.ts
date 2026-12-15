import type { CheckResult } from "./check";

export type Level = "good" | "warning" | "problem" | "info";

export interface Finding {
  level: Level;
  title: string;
  detail: string;
  /** What to do, in plain English. */
  fix?: string;
}

export interface SectionScore {
  id: "spf" | "dmarc" | "dkim";
  title: string;
  points: number;
  max: number;
  findings: Finding[];
}

export interface Report {
  score: number;
  grade: "A" | "B" | "C" | "D" | "E" | "F";
  sections: SectionScore[];
  notes: Finding[];
  /** True when the domain looks like it sends no mail. */
  noMail: boolean;
}

const gradeFor = (score: number): Report["grade"] => (score >= 90 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : score >= 40 ? "D" : score >= 20 ? "E" : "F");

function scoreSpf(r: CheckResult, noMail: boolean): SectionScore {
  const findings: Finding[] = [];
  const max = 30;
  let points = 0;
  const { spf } = r;

  if (spf.state === "missing") {
    findings.push({
      level: "problem",
      title: "No SPF record",
      detail: "Receivers cannot tell which servers are allowed to send mail for this domain.",
      fix: noMail
        ? 'Publish "v=spf1 -all" so that no server is allowed to send mail as this domain.'
        : 'Publish an SPF TXT record listing every service that sends mail for this domain, ending in "-all" or "~all".',
    });
    return { id: "spf", title: "SPF", points, max, findings };
  }

  if (spf.state === "multiple") {
    findings.push({
      level: "problem",
      title: `${spf.records.length} SPF records found`,
      detail: "A domain must publish only one SPF record. With more than one, receivers treat SPF as failed (permerror).",
      fix: "Merge them into a single SPF record.",
    });
    return { id: "spf", title: "SPF", points, max, findings };
  }

  const rec = spf.record!;
  if (rec.errors.length > 0) {
    findings.push({
      level: "problem",
      title: "The SPF record has errors",
      detail: rec.errors.join(" "),
      fix: "Correct the record. A receiver that finds a syntax error treats SPF as failed (permerror).",
    });
    return { id: "spf", title: "SPF", points, max, findings };
  }

  points = 10;
  findings.push({ level: "good", title: "One valid SPF record", detail: rec.raw });

  const all = rec.all;
  const redirect = rec.terms.find((t) => t.name === "redirect");
  if (all === "-") {
    points += 15;
    findings.push({ level: "good", title: 'Ends in "-all" (fail)', detail: "Mail from servers not listed fails SPF." });
  } else if (all === "~") {
    points += 10;
    findings.push({
      level: "warning",
      title: 'Ends in "~all" (softfail)',
      detail: "Mail from servers not listed is marked as a soft failure, which is weaker than a hard fail.",
      fix: 'Once every legitimate sender is listed, consider "-all". DMARC decides what happens to mail that fails, so change this together with your DMARC policy.',
    });
  } else if (all === "?") {
    points += 3;
    findings.push({ level: "problem", title: 'Ends in "?all" (neutral)', detail: "The record says nothing about servers that are not listed.", fix: 'End the record with "~all" or "-all".' });
  } else if (all === "+") {
    findings.push({ level: "problem", title: 'Ends in "+all"', detail: "This allows any server to send mail as this domain, so SPF gives no protection.", fix: 'Replace "+all" with "~all" or "-all".' });
  } else if (redirect) {
    points += 10;
    findings.push({ level: "info", title: `Uses redirect=${redirect.value}`, detail: "The policy comes from another domain's SPF record, so the ending depends on that record." });
  } else {
    points += 3;
    findings.push({ level: "warning", title: 'No "all" mechanism', detail: 'Without "all" or redirect, the default is neutral.', fix: 'End the record with "~all" or "-all".' });
  }

  const lookups = r.spfLookups;
  if (lookups) {
    if (lookups.overLimit) {
      findings.push({
        level: "problem",
        title: `More than 10 DNS lookups (${lookups.count})`,
        detail: "SPF allows at most 10 DNS lookups. Over the limit, receivers return permerror and SPF fails.",
        fix: "Remove unneeded include, a, mx, ptr or exists terms, or flatten some includes into IP addresses.",
      });
    } else if (lookups.incomplete) {
      points += 3;
      findings.push({ level: "info", title: `At least ${lookups.count} DNS lookups`, detail: "Some referenced records could not be followed, so the full count is not known. The limit is 10." });
    } else {
      points += 5;
      findings.push({
        level: lookups.count >= 9 ? "warning" : "good",
        title: `${lookups.count} of 10 DNS lookups used`,
        detail: lookups.count >= 9 ? "Close to the limit of 10. Adding another sender could break SPF." : "Within the limit of 10.",
      });
    }
    for (const p of lookups.problems) findings.push({ level: "warning", title: "A referenced SPF record has a problem", detail: p, fix: "Check the include or redirect target. A missing record makes SPF fail." });
  } else {
    points += 5;
  }

  for (const w of rec.warnings) findings.push({ level: "warning", title: "SPF warning", detail: w });
  return { id: "spf", title: "SPF", points: Math.min(points, max), max, findings };
}

function scoreDmarc(r: CheckResult, noMail: boolean): SectionScore {
  const findings: Finding[] = [];
  const max = 50;
  let points = 0;
  const { dmarc } = r;
  const example = noMail ? `v=DMARC1; p=reject;` : "v=DMARC1; p=none; rua=mailto:reports@example.com";

  if (dmarc.state === "missing") {
    findings.push({
      level: "problem",
      title: "No DMARC record",
      detail: "Without DMARC, receivers have no policy for mail that fails SPF and DKIM, and you get no reports.",
      fix: `The NCSC recommends every domain, including parked ones, has a DMARC record. Start with "${example}" and move to p=quarantine and then p=reject.`,
    });
    return { id: "dmarc", title: "DMARC", points, max, findings };
  }
  if (dmarc.state === "multiple") {
    findings.push({ level: "problem", title: `${dmarc.records.length} DMARC records found`, detail: "With more than one DMARC record, receivers ignore DMARC.", fix: "Keep a single DMARC record." });
    return { id: "dmarc", title: "DMARC", points, max, findings };
  }
  const rec = dmarc.record!;
  if (dmarc.state === "invalid-version" || rec.errors.length > 0 || !rec.p) {
    findings.push({ level: "problem", title: "The DMARC record has errors", detail: [...rec.errors, ...(dmarc.state === "invalid-version" ? ['The version tag is not "v=DMARC1".'] : [])].join(" "), fix: "Correct the record so receivers can apply it." });
    return { id: "dmarc", title: "DMARC", points, max, findings };
  }

  points = 5;
  findings.push({ level: "good", title: "One valid DMARC record", detail: rec.raw });
  const pct = rec.pct ?? 100;

  if (rec.p === "reject") {
    points += 40;
    findings.push({ level: "good", title: 'Policy "reject"', detail: "The NCSC says a reject policy on all your domains is the best way to prevent spoofing." });
  } else if (rec.p === "quarantine") {
    points += 22;
    findings.push({ level: "warning", title: 'Policy "quarantine"', detail: "Mail that fails DMARC goes to spam. This helps, but reject is stronger.", fix: 'When you are confident SPF and DKIM are right, the NCSC recommends moving to "p=reject".' });
  } else {
    points += 8;
    findings.push({
      level: "warning",
      title: 'Policy "none" (monitoring only)',
      detail: "A none policy collects reports but does not stop spoofed mail.",
      fix: 'The NCSC recommends starting with "none", then moving to "quarantine" and finally "reject" once SPF and DKIM are right.',
    });
  }
  if (pct < 100 && rec.p !== "none") {
    const lost = Math.round((rec.p === "reject" ? 10 : 6) * (1 - pct / 100));
    points -= lost;
    findings.push({ level: "warning", title: `Policy applied to ${pct}% of mail`, detail: `"pct=${pct}" means the policy applies to only part of the mail.`, fix: "Raise pct to 100 when you are confident." });
  }

  if (rec.rua.length > 0) {
    points += 5;
    findings.push({ level: "good", title: "Aggregate reports requested (rua)", detail: rec.rua.join(", ") });
  } else {
    findings.push({ level: "warning", title: "No rua address", detail: "No address is set to receive DMARC aggregate reports.", fix: 'Add "rua=mailto:" with a mailbox or a DMARC report service, so you can see who sends mail as your domain.' });
  }

  const sub = rec.sp ?? rec.p;
  if (rec.sp && rec.sp !== rec.p) {
    const rank = { none: 0, quarantine: 1, reject: 2 };
    if (rank[rec.sp] < rank[rec.p]) {
      points -= 3;
      findings.push({ level: "warning", title: `Subdomains have a weaker policy ("sp=${rec.sp}")`, detail: "Subdomains can be spoofed even if the main domain is protected.", fix: `Set "sp=${rec.p}" unless a subdomain sends mail that cannot pass DMARC yet.` });
    } else {
      findings.push({ level: "good", title: `Subdomain policy "sp=${rec.sp}"`, detail: "Subdomains are protected at least as strongly as the domain." });
    }
  } else if (!rec.sp) {
    findings.push({ level: "info", title: "No sp tag", detail: `Subdomains use the same policy as the domain ("${sub}").` });
  }

  if (rec.adkim === "s" || rec.aspf === "s") {
    findings.push({ level: "info", title: "Strict alignment", detail: `${rec.adkim === "s" ? "DKIM" : ""}${rec.adkim === "s" && rec.aspf === "s" ? " and " : ""}${rec.aspf === "s" ? "SPF" : ""} alignment is strict.` });
  }
  for (const w of rec.warnings) findings.push({ level: "warning", title: "DMARC warning", detail: w });
  return { id: "dmarc", title: "DMARC", points: Math.max(0, Math.min(points, max)), max, findings };
}

function scoreDkim(r: CheckResult): SectionScore | undefined {
  if (!r.selector || !r.dkim) return undefined;
  const findings: Finding[] = [];
  const max = 20;
  let points = 0;
  const d = r.dkim;
  const name = `${r.selector}._domainkey.${r.domain}`;

  if (d.state === "missing") {
    findings.push({ level: "problem", title: "No DKIM record for this selector", detail: `Nothing was found at ${name}.`, fix: "Check the selector name with your email provider. Selectors are provider-specific, so a missing selector does not prove DKIM is not used." });
    return { id: "dkim", title: "DKIM", points, max, findings };
  }
  const rec = d.record!;
  if (d.state === "multiple") findings.push({ level: "warning", title: "More than one TXT record at this name", detail: "Only the first was checked." });
  if (rec.revoked) {
    findings.push({ level: "problem", title: "The DKIM key is revoked", detail: "The public key is empty (p=), which means this key has been withdrawn.", fix: "If this selector is still used for signing, publish the current public key." });
    return { id: "dkim", title: "DKIM", points, max, findings };
  }
  if (rec.errors.length > 0) {
    findings.push({ level: "problem", title: "The DKIM record has errors", detail: rec.errors.join(" "), fix: "Correct the record." });
    return { id: "dkim", title: "DKIM", points, max, findings };
  }
  points = 15;
  findings.push({ level: "good", title: "DKIM key published", detail: `Key type: ${rec.keyType}${rec.bits ? `, about ${rec.bits} bits` : ""}.` });
  if (rec.keyType === "ed25519" || (rec.bits !== undefined && rec.bits >= 2048)) {
    points += 5;
  } else if (rec.bits !== undefined && rec.bits >= 1024) {
    points += 3;
  } else if (rec.bits !== undefined) {
    points += 1;
  } else {
    points += 3;
  }
  if (rec.flags.includes("y")) findings.push({ level: "info", title: "Testing mode (t=y)", detail: "Receivers must not treat a failed signature differently from an unsigned message." });
  for (const w of rec.warnings) findings.push({ level: "warning", title: "DKIM warning", detail: w });
  return { id: "dkim", title: "DKIM", points: Math.min(points, max), max, findings };
}

export function buildReport(r: CheckResult): Report {
  const spfNoMail = r.spf.state === "found" && r.spf.record?.all === "-" && r.spf.record.lookupTerms === 0 && r.spf.record.terms.length === 1;
  const noMail = (r.mx.nullMx || r.mx.noMx) && (spfNoMail || r.spf.state === "missing");
  const sections = [scoreSpf(r, noMail), scoreDmarc(r, noMail)];
  const dkim = scoreDkim(r);
  if (dkim) sections.push(dkim);
  const total = sections.reduce((n, s) => n + s.points, 0);
  const maxTotal = sections.reduce((n, s) => n + s.max, 0);
  const score = Math.round((total / maxTotal) * 100);

  const notes: Finding[] = [];
  if (r.mx.nullMx) notes.push({ level: "info", title: "Null MX record", detail: "The domain publishes a null MX (\"0 .\"), which means it accepts no mail." });
  else if (r.mx.noMx) notes.push({ level: "info", title: "No MX records", detail: "The domain has no MX records, so it does not receive mail in the usual way." });
  if (noMail) notes.push({ level: "info", title: "This domain does not appear to send mail", detail: 'The NCSC says parked domains and domains that send no mail should still publish "v=spf1 -all" and a DMARC record with "p=reject", so nobody can spoof them.' });
  if (!r.selector) notes.push({ level: "info", title: "DKIM not checked", detail: "Enter a DKIM selector to check a DKIM key. Selectors cannot be listed from DNS, so you need the name from your email provider." });
  return { score, grade: gradeFor(score), sections, notes, noMail };
}
