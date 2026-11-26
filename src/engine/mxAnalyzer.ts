import { isBenignDnsMiss } from './dnsProvider.ts';
import type {
  DnsProvider,
  DnsQueryError,
  MxAnalysis,
  MxExchangeAnalysis,
  SecurityFinding,
} from './types.ts';

const PROVIDER_SIGNATURES: { pattern: RegExp; name: string }[] = [
  { pattern: /\.google\.com$|\.googlemail\.com$/i, name: 'Google Workspace' },
  { pattern: /\.mail\.protection\.outlook\.com$/i, name: 'Microsoft 365' },
  { pattern: /\.pphosted\.com$/i, name: 'Proofpoint' },
  { pattern: /\.mimecast\.com$/i, name: 'Mimecast' },
  { pattern: /\.messagingengine\.com$/i, name: 'Fastmail' },
  { pattern: /\.protonmail\.ch$/i, name: 'Proton Mail' },
  { pattern: /\.zoho\.(?:com|eu|in|com\.au)$/i, name: 'Zoho Mail' },
  { pattern: /\.mx\.cloudflare\.net$/i, name: 'Cloudflare Email Routing' },
  { pattern: /\.amazonses\.com$/i, name: 'Amazon SES' },
  { pattern: /\.mailgun\.org$/i, name: 'Mailgun' },
  { pattern: /\.sendgrid\.net$/i, name: 'SendGrid' },
  { pattern: /\.barracudanetworks\.com$/i, name: 'Barracuda' },
  { pattern: /\.yahoodns\.net$/i, name: 'Yahoo Mail' },
  { pattern: /\.icloud\.com$/i, name: 'iCloud Mail' },
  { pattern: /\.improvmx\.com$/i, name: 'ImprovMX' },
  { pattern: /\.forwardemail\.net$/i, name: 'Forward Email' },
  { pattern: /\.emailsrvr\.com$/i, name: 'Rackspace Email' },
  { pattern: /\.secureserver\.net$/i, name: 'GoDaddy Email' },
];

export function detectMailProvider(exchange: string): string | null {
  const lower = exchange.toLowerCase();
  for (const sig of PROVIDER_SIGNATURES) {
    if (sig.pattern.test(lower)) return sig.name;
  }
  return null;
}

export async function analyzeMxAndDns(
  domain: string,
  provider: DnsProvider,
  prefetchedApexTxt?: string[]
): Promise<{ analysis: MxAnalysis; findings: SecurityFinding[]; dnsErrors: DnsQueryError[] }> {
  const findings: SecurityFinding[] = [];
  const dnsErrors: DnsQueryError[] = [];

  const [mxRes, apexARes, apexAAAARes, apexCnameRes, apexTxtRes] = await Promise.all([
    provider.resolveMx(domain),
    provider.resolve4(domain),
    provider.resolve6(domain),
    provider.resolveCname(domain),
    prefetchedApexTxt ? Promise.resolve({ ok: true, records: prefetchedApexTxt }) : provider.resolveTxt(domain),
  ]);

  const apexA = apexARes.ok ? apexARes.records : [];
  const apexAAAA = apexAAAARes.ok ? apexAAAARes.records : [];
  const apexCname = apexCnameRes.ok ? apexCnameRes.records : [];
  const otherTxtRecords = (apexTxtRes.ok ? apexTxtRes.records : []).filter((r) => !/^v=spf1(?:\s|$)/i.test(r.trim()));

  if (!mxRes.ok && !isBenignDnsMiss(mxRes.errorCode)) {
    dnsErrors.push({
      hostname: domain,
      recordType: 'MX',
      code: mxRes.errorCode ?? 'DNS_ERROR',
      message: mxRes.errorMessage ?? 'Failed to resolve MX records.',
    });
  }

  if (apexCname.length > 0) {
    findings.push({
      id: 'dns-apex-cname',
      category: 'DNS',
      severity: 'high',
      code: 'DNS_APEX_CNAME',
      title: 'CNAME record detected at domain apex',
      description: `The domain ${domain} returns a CNAME (${apexCname[0]}). RFC 1034 prohibits CNAME records from coexisting with other record types (such as MX, TXT/SPF, SOA, or NS), which can break mail routing and SPF resolution.`,
      recommendation: 'Replace apex CNAME records with A/AAAA records or DNS-provider ALIAS/ANAME flattening.',
      rfcReference: 'RFC 1034 §3.6.2',
    });
  }

  const rawMx = mxRes.ok ? [...mxRes.records].sort((a, b) => a.priority - b.priority) : [];

  // Check RFC 7505 Null MX ("0 .")
  const isNullMx = rawMx.length === 1 && rawMx[0].priority === 0 && (rawMx[0].exchange === '' || rawMx[0].exchange === '.');

  if (isNullMx) {
    findings.push({
      id: 'mx-null-mx',
      category: 'MX',
      severity: 'info',
      code: 'MX_NULL_RECORD',
      title: 'Null MX record configured (RFC 7505)',
      description: `${domain} publishes a Null MX record ("0 ."), explicitly signaling that this domain does not accept inbound email. This is recommended best practice for non-mail / parked domains.`,
      recommendation: 'Ensure SPF ("v=spf1 -all") and DMARC ("v=DMARC1; p=reject") are also published if this domain should never send email.',
      rfcReference: 'RFC 7505',
    });

    return {
      analysis: {
        status: 'pass',
        isNullMx: true,
        records: [
          {
            priority: 0,
            exchange: '.',
            provider: 'Null MX (Non-receiving)',
            ipv4: [],
            ipv6: [],
            isCname: false,
            cnameTarget: null,
            resolvable: true,
          },
        ],
        detectedProviders: ['Null MX (Non-receiving)'],
        hasIpv6: false,
        hasRedundancy: false,
        apexA,
        apexAAAA,
        apexCname,
        otherTxtRecords,
        dnsErrors,
      },
      findings,
      dnsErrors,
    };
  }

  if (rawMx.length === 0) {
    const hasImplicitFallback = apexA.length > 0 || apexAAAA.length > 0;
    findings.push({
      id: 'mx-missing',
      category: 'MX',
      severity: hasImplicitFallback ? 'medium' : 'high',
      code: 'MX_MISSING',
      title: 'No MX records published for domain',
      description: hasImplicitFallback
        ? `No MX records were found for ${domain}. Under RFC 5321 §5.1, senders may fall back to the domain's A/AAAA records (${[...apexA, ...apexAAAA].slice(0, 2).join(', ')}), which is fragile and unintended for most web hosts.`
        : `No MX, A, or AAAA records were found for ${domain}. This domain cannot receive email or bounce notifications.`,
      recommendation:
        'If this domain receives email, publish MX records pointing to your mail provider. If it intentionally does not receive email, publish an explicit Null MX record ("0 .") per RFC 7505.',
      rfcReference: 'RFC 5321 §5.1 / RFC 7505',
    });

    return {
      analysis: {
        status: 'missing',
        isNullMx: false,
        records: [],
        detectedProviders: [],
        hasIpv6: false,
        hasRedundancy: false,
        apexA,
        apexAAAA,
        apexCname,
        otherTxtRecords,
        dnsErrors,
      },
      findings,
      dnsErrors,
    };
  }

  // Inspect each MX host in parallel
  const analyzedRecords: MxExchangeAnalysis[] = await Promise.all(
    rawMx.map(async (mx) => {
      const host = mx.exchange;
      if (!host || host === '.') {
        return {
          priority: mx.priority,
          exchange: '.',
          provider: 'Null MX',
          ipv4: [],
          ipv6: [],
          isCname: false,
          cnameTarget: null,
          resolvable: false,
          error: 'Null MX mixed with other MX records violates RFC 7505.',
        };
      }

      const [a4, a6, cname] = await Promise.all([
        provider.resolve4(host),
        provider.resolve6(host),
        provider.resolveCname(host),
      ]);

      const ipv4 = a4.ok ? a4.records : [];
      const ipv6 = a6.ok ? a6.records : [];
      const isCname = cname.ok && cname.records.length > 0;
      const cnameTarget = isCname ? cname.records[0] : null;
      const resolvable = ipv4.length > 0 || ipv6.length > 0;

      if (!a4.ok && !isBenignDnsMiss(a4.errorCode)) {
        dnsErrors.push({
          hostname: host,
          recordType: 'A',
          code: a4.errorCode ?? 'DNS_ERROR',
          message: a4.errorMessage ?? 'Failed to resolve MX host A record.',
        });
      }

      return {
        priority: mx.priority,
        exchange: host,
        provider: detectMailProvider(host),
        ipv4,
        ipv6,
        isCname,
        cnameTarget,
        resolvable,
        error: resolvable ? undefined : 'MX target has neither A nor AAAA address records.',
      };
    })
  );

  // Check for MX hygiene issues
  const unresolvable = analyzedRecords.filter((r) => !r.resolvable);
  if (unresolvable.length > 0) {
    findings.push({
      id: 'mx-unresolvable-host',
      category: 'MX',
      severity: 'high',
      code: 'MX_UNRESOLVABLE_HOST',
      title: `${unresolvable.length} MX host(s) do not resolve to an IP address`,
      description: `The following MX target(s) failed A and AAAA resolution: ${unresolvable.map((r) => r.exchange).join(', ')}. Mail routed to these hosts will defer or bounce.`,
      recommendation: 'Verify the hostname spelling in your MX records or remove decommissioned mail servers.',
      rfcReference: 'RFC 5321 §5.1',
    });
  }

  const cnameTargets = analyzedRecords.filter((r) => r.isCname);
  if (cnameTargets.length > 0) {
    findings.push({
      id: 'mx-cname-target',
      category: 'MX',
      severity: 'medium',
      code: 'MX_CNAME_TARGET',
      title: `MX record points to a CNAME alias (${cnameTargets.map((c) => c.exchange).join(', ')})`,
      description:
        'RFC 2181 §10.3 specifies that MX records must point directly to a canonical hostname with A/AAAA records, not a CNAME alias. Some MTAs reject or misroute mail when MX points to a CNAME.',
      recommendation: `Update your MX record to point directly to the canonical target (${cnameTargets[0].cnameTarget ?? 'A/AAAA host'}).`,
      rfcReference: 'RFC 2181 §10.3',
    });
  }

  const hasRedundancy = analyzedRecords.length >= 2;
  const detectedProviders = Array.from(
    new Set(analyzedRecords.map((r) => r.provider).filter((p): p is string => Boolean(p)))
  );

  // Note: Microsoft 365 intentionally uses a single resilient MX endpoint (high-availability VIP)
  const isMicrosoft365SingleVip =
    analyzedRecords.length === 1 && detectedProviders.includes('Microsoft 365');

  if (!hasRedundancy && !isMicrosoft365SingleVip) {
    findings.push({
      id: 'mx-single-record',
      category: 'MX',
      severity: 'low',
      code: 'MX_NO_REDUNDANCY',
      title: 'Only one MX record configured',
      description: `${domain} lists a single mail exchange host (${analyzedRecords[0].exchange}). If this endpoint becomes unreachable and is not backed by an anycast/load-balanced cluster, inbound mail delivery will be delayed.`,
      recommendation: 'Confirm with your mail provider whether backup MX records should be published for failover redundancy.',
      rfcReference: 'RFC 5321 §5',
    });
  }

  const hasIpv6 = analyzedRecords.some((r) => r.ipv6.length > 0);
  if (!hasIpv6 && unresolvable.length === 0) {
    findings.push({
      id: 'mx-no-ipv6',
      category: 'MX',
      severity: 'info',
      code: 'MX_NO_IPV6',
      title: 'MX hosts have no IPv6 (AAAA) records',
      description: 'None of the configured mail exchange hosts publish IPv6 AAAA records. Mail delivery works over IPv4, though dual-stack IPv6 is increasingly standard.',
      recommendation: 'Optional: enable IPv6 AAAA records if supported by your mail hosting infrastructure.',
    });
  }

  const hasCriticalOrHigh = findings.some((f) => f.severity === 'critical' || f.severity === 'high');
  const hasMedium = findings.some((f) => f.severity === 'medium');
  const status: MxAnalysis['status'] = hasCriticalOrHigh ? 'fail' : hasMedium ? 'warning' : 'pass';

  return {
    analysis: {
      status,
      isNullMx: false,
      records: analyzedRecords,
      detectedProviders,
      hasIpv6,
      hasRedundancy,
      apexA,
      apexAAAA,
      apexCname,
      otherTxtRecords,
      dnsErrors,
    },
    findings,
    dnsErrors,
  };
}
