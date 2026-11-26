import { analyzeDkim } from './dkimAnalyzer.ts';
import { analyzeDmarc } from './dmarcAnalyzer.ts';
import { isBenignDnsMiss, NodeDnsProvider } from './dnsProvider.ts';
import { analyzeMxAndDns } from './mxAnalyzer.ts';
import { analyzeSpf } from './spfAnalyzer.ts';
import type {
  AuditCounts,
  AuditReport,
  DnsProvider,
  DnsQueryError,
  OverallPosture,
  SecurityFinding,
  Severity,
} from './types.ts';
import { normalizeAndValidateDomain, normalizeSelectors } from './validation.ts';

const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

export interface AuditDomainOptions {
  provider?: DnsProvider;
  dkimSelectors?: string[];
  timeoutMs?: number;
}

export async function auditDomain(rawDomain: string, options: AuditDomainOptions = {}): Promise<AuditReport> {
  const validation = normalizeAndValidateDomain(rawDomain);
  if (!validation.ok) {
    throw new Error(validation.error);
  }
  const domain = validation.domain;
  const customSelectors = normalizeSelectors(options.dkimSelectors);
  const provider = options.provider ?? new NodeDnsProvider({ timeoutMs: options.timeoutMs ?? 5000 });

  const startTime = Date.now();
  const rootDnsErrors: DnsQueryError[] = [];

  // Pre-fetch apex TXT once so SPF and DNS consistency share the exact same snapshot
  const apexTxtRes = await provider.resolveTxt(domain);
  const apexTxtRecords = apexTxtRes.ok ? apexTxtRes.records : [];
  if (!apexTxtRes.ok && !isBenignDnsMiss(apexTxtRes.errorCode)) {
    rootDnsErrors.push({
      hostname: domain,
      recordType: 'TXT',
      code: apexTxtRes.errorCode ?? 'DNS_ERROR',
      message: apexTxtRes.errorMessage ?? 'Failed to resolve domain TXT records.',
    });
  }

  const [spfResult, dkimResult, dmarcResult, mxResult] = await Promise.all([
    analyzeSpf(domain, provider, apexTxtRecords),
    analyzeDkim(domain, provider, customSelectors),
    analyzeDmarc(domain, provider),
    analyzeMxAndDns(domain, provider, apexTxtRecords),
  ]);

  const dnsErrors: DnsQueryError[] = [
    ...rootDnsErrors,
    ...spfResult.dnsErrors,
    ...dkimResult.dnsErrors,
    ...dmarcResult.dnsErrors,
    ...mxResult.dnsErrors,
  ];

  // Cross-protocol consistency checks
  const extraFindings: SecurityFinding[] = [];

  // Check if domain appears to be completely non-existent in DNS
  const totalExistenceSignals =
    apexTxtRecords.length +
    mxResult.analysis.records.length +
    mxResult.analysis.apexA.length +
    mxResult.analysis.apexAAAA.length +
    mxResult.analysis.apexCname.length +
    dmarcResult.analysis.rawRecords.length +
    dkimResult.analysis.discoveredSelectors.length;

  const hasHardDnsFailure =
    dnsErrors.length > 0 &&
    totalExistenceSignals === 0;

  if (totalExistenceSignals === 0) {
    extraFindings.push({
      id: 'dns-domain-unresolvable',
      category: 'DNS',
      severity: 'critical',
      code: 'DNS_NO_RECORDS_FOUND',
      title: `No public DNS records resolved for ${domain}`,
      description:
        dnsErrors.length > 0
          ? `DNS resolution encountered server/timeout errors (${dnsErrors[0].code}) and no A, AAAA, MX, TXT, or DMARC records were returned.`
          : `No A, AAAA, CNAME, MX, TXT, DKIM, or DMARC records were found for ${domain}. The domain may be unregistered, expired, or lacking DNS delegation.`,
      recommendation: 'Verify the domain spelling, registrar nameservers, and authoritative DNS zone configuration.',
    });
  }

  // Check parked / Null MX domain that still lacks SPF -all or DMARC reject
  if (mxResult.analysis.isNullMx && (spfResult.analysis.allQualifier !== '-' || dmarcResult.analysis.policy !== 'reject')) {
    extraFindings.push({
      id: 'dns-parked-hardening',
      category: 'DNS',
      severity: 'medium',
      code: 'PARKED_DOMAIN_INCOMPLETE_DEFENSE',
      title: 'Non-receiving (Null MX) domain is not fully locked against outbound spoofing',
      description: `${domain} publishes a Null MX record, indicating it does not receive mail, yet does not combine "v=spf1 -all" with "v=DMARC1; p=reject".`,
      recommendation: 'For parked or non-mail domains, publish "v=spf1 -all" at apex and "v=DMARC1; p=reject; sp=reject;" at _dmarc.',
      rfcReference: 'RFC 7505',
    });
  }

  const allFindings = [
    ...extraFindings,
    ...spfResult.findings,
    ...dmarcResult.findings,
    ...dkimResult.findings,
    ...mxResult.findings,
  ].sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]);

  let passedChecks = 0;
  if (spfResult.analysis.status === 'pass') passedChecks += 1;
  if (dkimResult.analysis.status === 'pass') passedChecks += 1;
  if (dmarcResult.analysis.status === 'pass') passedChecks += 1;
  if (mxResult.analysis.status === 'pass') passedChecks += 1;

  const counts: AuditCounts = {
    critical: allFindings.filter((f) => f.severity === 'critical').length,
    high: allFindings.filter((f) => f.severity === 'high').length,
    medium: allFindings.filter((f) => f.severity === 'medium').length,
    low: allFindings.filter((f) => f.severity === 'low').length,
    info: allFindings.filter((f) => f.severity === 'info').length,
    passedChecks,
  };

  let posture: OverallPosture;
  if (hasHardDnsFailure || totalExistenceSignals === 0) {
    posture = 'DNS Failure';
  } else if (counts.critical > 0 || counts.high > 0) {
    posture = 'At Risk';
  } else if (counts.medium > 0 || counts.low > 0 || dkimResult.analysis.status === 'not_found') {
    posture = 'Partially Configured';
  } else {
    posture = 'Protected';
  }

  const durationMs = Math.max(1, Date.now() - startTime);

  return {
    domain,
    auditedAt: new Date().toISOString(),
    durationMs,
    posture,
    counts,
    spf: spfResult.analysis,
    dkim: dkimResult.analysis,
    dmarc: dmarcResult.analysis,
    mx: mxResult.analysis,
    findings: allFindings,
    dnsErrors,
  };
}
