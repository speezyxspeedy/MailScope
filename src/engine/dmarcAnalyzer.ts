import { isBenignDnsMiss } from './dnsProvider.ts';
import type {
  DmarcAnalysis,
  DmarcExternalReportCheck,
  DmarcTag,
  DnsProvider,
  DnsQueryError,
  SecurityFinding,
} from './types.ts';

const TAG_DESCRIPTIONS: Record<string, string> = {
  v: 'Protocol version (must be DMARC1)',
  p: 'Policy for organizational domain (none, quarantine, or reject)',
  sp: 'Policy for subdomains (defaults to p if omitted)',
  pct: 'Percentage of messages subject to filtering (0–100)',
  adkim: 'DKIM identifier alignment mode (r = relaxed, s = strict)',
  aspf: 'SPF identifier alignment mode (r = relaxed, s = strict)',
  rua: 'Aggregate report destination URIs',
  ruf: 'Forensic (failure) report destination URIs',
  fo: 'Failure reporting options (0, 1, d, s)',
  ri: 'Aggregate report interval in seconds (default 86400)',
  rf: 'Forensic report format (default afrf)',
};

function parseDmarcTags(record: string): { key: string; value: string }[] {
  const result: { key: string; value: string }[] = [];
  for (const segment of record.split(';')) {
    const trimmed = segment.trim();
    if (!trimmed) continue;
    const eqIdx = trimmed.indexOf('=');
    if (eqIdx === -1) {
      result.push({ key: trimmed.toLowerCase(), value: '' });
      continue;
    }
    const key = trimmed.slice(0, eqIdx).trim().toLowerCase();
    const value = trimmed.slice(eqIdx + 1).trim();
    result.push({ key, value });
  }
  return result;
}

function extractDomainFromMailto(uri: string): string | null {
  const cleaned = uri.trim();
  if (!cleaned.toLowerCase().startsWith('mailto:')) return null;
  const withoutScheme = cleaned.slice('mailto:'.length).split('!')[0];
  const atIndex = withoutScheme.lastIndexOf('@');
  if (atIndex === -1) return null;
  const host = withoutScheme.slice(atIndex + 1).trim().toLowerCase();
  return host || null;
}

function isSameOrSubdomain(reportDomain: string, auditedDomain: string): boolean {
  return reportDomain === auditedDomain || reportDomain.endsWith(`.${auditedDomain}`) || auditedDomain.endsWith(`.${reportDomain}`);
}

export async function analyzeDmarc(
  domain: string,
  provider: DnsProvider
): Promise<{ analysis: DmarcAnalysis; findings: SecurityFinding[]; dnsErrors: DnsQueryError[] }> {
  const fqdn = `_dmarc.${domain}`;
  const findings: SecurityFinding[] = [];
  const dnsErrors: DnsQueryError[] = [];

  const recommendedBaseline = `v=DMARC1; p=quarantine; sp=reject; adkim=r; aspf=r; pct=100; rua=mailto:dmarc-reports@${domain}`;

  const txtRes = await provider.resolveTxt(fqdn);
  if (!txtRes.ok) {
    if (!isBenignDnsMiss(txtRes.errorCode)) {
      dnsErrors.push({
        hostname: fqdn,
        recordType: 'TXT',
        code: txtRes.errorCode ?? 'DNS_ERROR',
        message: txtRes.errorMessage ?? 'Failed to resolve DMARC TXT record.',
      });
    }

    findings.push({
      id: 'dmarc-missing',
      category: 'DMARC',
      severity: 'critical',
      code: 'DMARC_MISSING',
      title: 'No DMARC TXT record published',
      description: `No TXT record was found at ${fqdn}. Without DMARC, receiving mail servers receive no policy guidance on how to handle unauthenticated mail claiming to come from ${domain}, and you receive no aggregate abuse visibility.`,
      recommendation:
        'Start by publishing a monitoring record with an aggregate reporting address (p=none; rua=...) to audit legitimate senders, then progressively move to p=quarantine and p=reject.',
      rfcReference: 'RFC 7489 §6.1',
      suggestedRecord: {
        host: fqdn,
        type: 'TXT',
        value: `v=DMARC1; p=none; rua=mailto:dmarc-reports@${domain}; adkim=r; aspf=r`,
      },
    });

    return {
      analysis: {
        status: 'missing',
        fqdn,
        rawRecords: [],
        primaryRecord: null,
        hasMultipleRecords: false,
        policy: null,
        subdomainPolicy: null,
        percentage: 100,
        adkim: 'r',
        aspf: 'r',
        rua: [],
        ruf: [],
        fo: null,
        ri: null,
        tags: [],
        externalReportChecks: [],
        recommendedRecord: `v=DMARC1; p=none; rua=mailto:dmarc-reports@${domain}; adkim=r; aspf=r`,
      },
      findings,
      dnsErrors,
    };
  }

  const dmarcRecords = txtRes.records.filter((r) => /^\s*v\s*=\s*DMARC1(?:\s*;|$)/i.test(r));
  if (dmarcRecords.length === 0) {
    findings.push({
      id: 'dmarc-invalid-prefix',
      category: 'DMARC',
      severity: 'critical',
      code: 'DMARC_INVALID_VERSION',
      title: `TXT record exists at ${fqdn} without a valid "v=DMARC1" tag`,
      description:
        'RFC 7489 requires the DMARC record to begin with "v=DMARC1;". Existing TXT records at _dmarc were ignored by DMARC evaluators.',
      recommendation: 'Publish a valid DMARC record starting with "v=DMARC1;".',
      rfcReference: 'RFC 7489 §6.3',
      suggestedRecord: {
        host: fqdn,
        type: 'TXT',
        value: `v=DMARC1; p=none; rua=mailto:dmarc-reports@${domain}`,
      },
    });

    return {
      analysis: {
        status: 'fail',
        fqdn,
        rawRecords: txtRes.records,
        primaryRecord: null,
        hasMultipleRecords: false,
        policy: null,
        subdomainPolicy: null,
        percentage: 100,
        adkim: 'r',
        aspf: 'r',
        rua: [],
        ruf: [],
        fo: null,
        ri: null,
        tags: [],
        externalReportChecks: [],
        recommendedRecord: recommendedBaseline,
      },
      findings,
      dnsErrors,
    };
  }

  const hasMultipleRecords = dmarcRecords.length > 1;
  if (hasMultipleRecords) {
    findings.push({
      id: 'dmarc-multiple-records',
      category: 'DMARC',
      severity: 'critical',
      code: 'DMARC_MULTIPLE_RECORDS',
      title: `Multiple DMARC records detected at ${fqdn} (${dmarcRecords.length} found)`,
      description:
        'RFC 7489 §6.6.3 specifies that when multiple valid DMARC records are returned, DMARC processing must be abandoned as if no policy exists.',
      recommendation: 'Remove duplicate DMARC TXT records so exactly one "v=DMARC1" record exists at _dmarc.',
      rfcReference: 'RFC 7489 §6.6.3',
    });
  }

  const primaryRecord = dmarcRecords[0].trim();
  const parsedPairs = parseDmarcTags(primaryRecord);

  let policy: 'none' | 'quarantine' | 'reject' | null = null;
  let subdomainPolicy: 'none' | 'quarantine' | 'reject' | null = null;
  let percentage = 100;
  let adkim: 'r' | 's' = 'r';
  let aspf: 'r' | 's' = 'r';
  let rua: string[] = [];
  let ruf: string[] = [];
  let fo: string | null = null;
  let ri: number | null = null;
  const tags: DmarcTag[] = [];
  const invalidTags: string[] = [];

  for (const { key, value } of parsedPairs) {
    let valid = true;
    if (key === 'v') {
      valid = value === 'DMARC1';
    } else if (key === 'p') {
      const lower = value.toLowerCase();
      if (lower === 'none' || lower === 'quarantine' || lower === 'reject') {
        policy = lower;
      } else {
        valid = false;
      }
    } else if (key === 'sp') {
      const lower = value.toLowerCase();
      if (lower === 'none' || lower === 'quarantine' || lower === 'reject') {
        subdomainPolicy = lower;
      } else {
        valid = false;
      }
    } else if (key === 'pct') {
      const num = Number(value);
      if (Number.isInteger(num) && num >= 0 && num <= 100) {
        percentage = num;
      } else {
        valid = false;
      }
    } else if (key === 'adkim') {
      const lower = value.toLowerCase();
      if (lower === 'r' || lower === 's') adkim = lower;
      else valid = false;
    } else if (key === 'aspf') {
      const lower = value.toLowerCase();
      if (lower === 'r' || lower === 's') aspf = lower;
      else valid = false;
    } else if (key === 'rua') {
      rua = value
        .split(',')
        .map((u) => u.trim())
        .filter(Boolean);
      valid = rua.length > 0 && rua.every((u) => /^mailto:[^@\s]+@[^@\s]+/i.test(u));
    } else if (key === 'ruf') {
      ruf = value
        .split(',')
        .map((u) => u.trim())
        .filter(Boolean);
      valid = ruf.length > 0 && ruf.every((u) => /^mailto:[^@\s]+@[^@\s]+/i.test(u));
    } else if (key === 'fo') {
      fo = value;
      valid = /^[01ds](?::[01ds])*$/i.test(value);
    } else if (key === 'ri') {
      const num = Number(value);
      if (Number.isInteger(num) && num > 0) ri = num;
      else valid = false;
    } else if (key === 'rf') {
      valid = value.length > 0;
    } else {
      valid = false;
    }

    if (!valid) invalidTags.push(`${key}=${value}`);
    tags.push({
      key,
      value,
      description: TAG_DESCRIPTIONS[key] ?? 'Unrecognized DMARC tag',
      valid,
    });
  }

  if (!policy) {
    findings.push({
      id: 'dmarc-missing-policy',
      category: 'DMARC',
      severity: 'critical',
      code: 'DMARC_MISSING_POLICY',
      title: 'DMARC record is missing a valid "p=" policy tag',
      description: 'The required "p=" tag (none, quarantine, or reject) was missing or invalid, making the DMARC record unusable.',
      recommendation: 'Add a valid "p=" policy tag (e.g., p=quarantine or p=reject once senders are verified).',
      rfcReference: 'RFC 7489 §6.3',
    });
  } else if (policy === 'none') {
    findings.push({
      id: 'dmarc-policy-none',
      category: 'DMARC',
      severity: 'high',
      code: 'DMARC_POLICY_NONE',
      title: 'DMARC policy is in monitor-only mode (p=none)',
      description:
        'A "p=none" policy collects telemetry without instructing receiving mail servers to quarantine or reject unauthenticated mail. While appropriate during initial deployment, leaving p=none indefinitely provides no active enforcement against direct-domain spoofing.',
      recommendation:
        'Review aggregate reports to confirm all legitimate mail streams pass aligned SPF or DKIM, then upgrade to "p=quarantine" and eventually "p=reject".',
      rfcReference: 'RFC 7489 §6.3',
      suggestedRecord: {
        host: fqdn,
        type: 'TXT',
        value: primaryRecord.replace(/\bp\s*=\s*none\b/i, 'p=quarantine'),
      },
    });
  } else if (policy === 'quarantine') {
    findings.push({
      id: 'dmarc-policy-quarantine',
      category: 'DMARC',
      severity: 'info',
      code: 'DMARC_POLICY_QUARANTINE',
      title: 'DMARC enforcement is set to quarantine (p=quarantine)',
      description:
        'Unauthorized mail failing DMARC alignment is recommended for spam/junk placement. Upgrading to "p=reject" provides stronger enforcement once false positives are ruled out.',
      recommendation: 'Confirm zero legitimate failures in aggregate reports, then consider progressing to "p=reject".',
      rfcReference: 'RFC 7489 §6.3',
    });
  }

  if (policy && policy !== 'none' && percentage < 100) {
    findings.push({
      id: 'dmarc-partial-pct',
      category: 'DMARC',
      severity: 'medium',
      code: 'DMARC_PARTIAL_PERCENTAGE',
      title: `DMARC enforcement applies to only ${percentage}% of messages (pct=${percentage})`,
      description: `Because "pct=${percentage}" is configured, ${100 - percentage}% of unauthenticated messages bypass the "${policy}" policy.`,
      recommendation: 'Once monitoring confirms legitimate sources align cleanly, increase "pct=100" (or remove pct, which defaults to 100).',
      rfcReference: 'RFC 7489 §6.3',
    });
  }

  if (policy && policy !== 'none' && subdomainPolicy === 'none') {
    findings.push({
      id: 'dmarc-weak-subdomain-policy',
      category: 'DMARC',
      severity: 'medium',
      code: 'DMARC_SUBDOMAIN_NONE',
      title: 'Subdomain policy overrides enforcement to none (sp=none)',
      description: `The organizational domain enforces "p=${policy}", but "sp=none" leaves subdomains unprotected against spoofing.`,
      recommendation: 'Remove "sp=none" (so subdomains inherit p) or set "sp=reject" / "sp=quarantine".',
      rfcReference: 'RFC 7489 §6.3',
    });
  }

  if (rua.length === 0) {
    findings.push({
      id: 'dmarc-no-rua',
      category: 'DMARC',
      severity: 'low',
      code: 'DMARC_NO_RUA',
      title: 'No aggregate reporting URI (rua) configured',
      description:
        'Without a "rua=" tag, you will not receive XML aggregate authentication reports from mail receivers, making it difficult to detect misconfigured senders or spoofing attempts.',
      recommendation: `Add a reporting address such as "rua=mailto:dmarc-reports@${domain}" to your DMARC record.`,
      rfcReference: 'RFC 7489 §7.1',
    });
  }

  if (invalidTags.length > 0) {
    findings.push({
      id: 'dmarc-invalid-tags',
      category: 'DMARC',
      severity: 'medium',
      code: 'DMARC_INVALID_TAGS',
      title: `Invalid or malformed DMARC tag(s): ${invalidTags.join(', ')}`,
      description: 'One or more tags in the DMARC TXT record do not match RFC 7489 syntax and may be ignored by receivers.',
      recommendation: 'Correct or remove the malformed tags in the _dmarc TXT record.',
      rfcReference: 'RFC 7489 §6.3',
    });
  }

  // Verify external RUA authorization (RFC 7489 §7.1)
  const externalReportChecks: DmarcExternalReportCheck[] = [];
  for (const uri of rua.slice(0, 4)) {
    const reportDomain = extractDomainFromMailto(uri);
    if (!reportDomain || isSameOrSubdomain(reportDomain, domain)) continue;

    const authFqdn = `${domain}._report._dmarc.${reportDomain}`;
    const authRes = await provider.resolveTxt(authFqdn);
    const authorized = authRes.ok && authRes.records.some((r) => /^\s*v\s*=\s*DMARC1\b/i.test(r));

    externalReportChecks.push({
      uri,
      reportDomain,
      authorized,
      recordChecked: authFqdn,
      error: authorized ? undefined : authRes.errorMessage ?? 'Missing external reporting authorization TXT record.',
    });

    if (!authorized) {
      findings.push({
        id: `dmarc-ext-rua-unauth-${reportDomain}`,
        category: 'DMARC',
        severity: 'low',
        code: 'DMARC_EXTERNAL_RUA_UNAUTHORIZED',
        title: `External DMARC report destination "${reportDomain}" lacks DNS authorization`,
        description: `Reports are directed to ${uri}, which is outside ${domain}, but no authorizing "v=DMARC1" TXT record was found at ${authFqdn}. RFC-compliant receivers will drop aggregate reports to unauthorized external domains.`,
        recommendation: `Publish a TXT record "v=DMARC1" at ${authFqdn} on ${reportDomain}, or use a reporting mailbox within ${domain}.`,
        rfcReference: 'RFC 7489 §7.1',
      });
    }
  }

  const hasCriticalOrHigh = findings.some((f) => f.severity === 'critical' || f.severity === 'high');
  const hasMedium = findings.some((f) => f.severity === 'medium');
  const status: DmarcAnalysis['status'] = hasCriticalOrHigh ? 'fail' : hasMedium ? 'warning' : 'pass';

  const recommendedRecord =
    policy === 'reject' && percentage === 100 && rua.length > 0 && !hasMultipleRecords && invalidTags.length === 0
      ? primaryRecord
      : `v=DMARC1; p=${policy === 'reject' ? 'reject' : 'quarantine'}; sp=reject; adkim=${adkim}; aspf=${aspf}; pct=100; rua=${rua[0] ?? `mailto:dmarc-reports@${domain}`}`;

  return {
    analysis: {
      status,
      fqdn,
      rawRecords: dmarcRecords,
      primaryRecord,
      hasMultipleRecords,
      policy,
      subdomainPolicy,
      percentage,
      adkim,
      aspf,
      rua,
      ruf,
      fo,
      ri,
      tags,
      externalReportChecks,
      recommendedRecord,
    },
    findings,
    dnsErrors,
  };
}
