import { isBenignDnsMiss } from './dnsProvider.ts';
import type {
  DnsProvider,
  DnsQueryError,
  SecurityFinding,
  SpfAnalysis,
  SpfIncludeNode,
  SpfMechanism,
} from './types.ts';

const MAX_RFC_LOOKUPS = 10;
const MAX_VOID_LOOKUPS = 2;
const HARD_LOOKUP_CAP = 25;
const MAX_RECURSION_DEPTH = 8;

const IPV4_CIDR_REGEX =
  /^(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)(?:\/(?:3[0-2]|[12]?\d))?$/;
const IPV6_CIDR_REGEX = /^[0-9a-fA-F:]+(?:\/(?:12[0-8]|1[01]\d|\d{1,2}))?$/;

function extractSpfRecords(txtRecords: string[]): string[] {
  return txtRecords.filter((rec) => /^v=spf1(?:\s|$)/i.test(rec.trim()));
}

function parseMechanism(token: string): { mechanism: SpfMechanism; syntaxError?: string } {
  const trimmed = token.trim();
  let qualifier: '+' | '-' | '~' | '?' = '+';
  let body = trimmed;

  if (body.startsWith('+') || body.startsWith('-') || body.startsWith('~') || body.startsWith('?')) {
    qualifier = body[0] as '+' | '-' | '~' | '?';
    body = body.slice(1);
  }

  const lower = body.toLowerCase();

  if (lower === 'all') {
    return {
      mechanism: { raw: trimmed, qualifier, type: 'all', value: '', lookupCost: 0 },
    };
  }

  if (lower.startsWith('redirect=')) {
    const target = body.slice('redirect='.length).trim().toLowerCase();
    if (!target) {
      return {
        mechanism: { raw: trimmed, qualifier, type: 'redirect', value: '', lookupCost: 1 },
        syntaxError: `Modifier "${trimmed}" is missing a target domain.`,
      };
    }
    return {
      mechanism: { raw: trimmed, qualifier, type: 'redirect', value: target, lookupCost: 1 },
    };
  }

  if (lower.startsWith('exp=')) {
    return {
      mechanism: { raw: trimmed, qualifier, type: 'exp', value: body.slice(4), lookupCost: 0 },
    };
  }

  if (lower.startsWith('include:')) {
    const target = body.slice('include:'.length).trim().toLowerCase();
    if (!target || !target.includes('.')) {
      return {
        mechanism: { raw: trimmed, qualifier, type: 'include', value: target, lookupCost: 1 },
        syntaxError: `Mechanism "${trimmed}" does not specify a valid domain.`,
      };
    }
    return {
      mechanism: { raw: trimmed, qualifier, type: 'include', value: target, lookupCost: 1 },
    };
  }

  if (lower.startsWith('ip4:')) {
    const val = body.slice('ip4:'.length).trim();
    if (!IPV4_CIDR_REGEX.test(val)) {
      return {
        mechanism: { raw: trimmed, qualifier, type: 'ip4', value: val, lookupCost: 0 },
        syntaxError: `Invalid IPv4 address or CIDR notation in "${trimmed}".`,
      };
    }
    return {
      mechanism: { raw: trimmed, qualifier, type: 'ip4', value: val, lookupCost: 0 },
    };
  }

  if (lower.startsWith('ip6:')) {
    const val = body.slice('ip6:'.length).trim();
    if (!val.includes(':') || !IPV6_CIDR_REGEX.test(val)) {
      return {
        mechanism: { raw: trimmed, qualifier, type: 'ip6', value: val, lookupCost: 0 },
        syntaxError: `Invalid IPv6 address or CIDR notation in "${trimmed}".`,
      };
    }
    return {
      mechanism: { raw: trimmed, qualifier, type: 'ip6', value: val, lookupCost: 0 },
    };
  }

  if (lower === 'a' || lower.startsWith('a:') || lower.startsWith('a/')) {
    const val = lower === 'a' ? '' : body.slice(body[1] === ':' ? 2 : 1);
    return {
      mechanism: { raw: trimmed, qualifier, type: 'a', value: val, lookupCost: 1 },
    };
  }

  if (lower === 'mx' || lower.startsWith('mx:') || lower.startsWith('mx/')) {
    const val = lower === 'mx' ? '' : body.slice(body[2] === ':' ? 3 : 2);
    return {
      mechanism: { raw: trimmed, qualifier, type: 'mx', value: val, lookupCost: 1 },
    };
  }

  if (lower === 'ptr' || lower.startsWith('ptr:')) {
    const val = lower === 'ptr' ? '' : body.slice(4);
    return {
      mechanism: {
        raw: trimmed,
        qualifier,
        type: 'ptr',
        value: val,
        lookupCost: 1,
        note: 'Deprecated by RFC 7208 §5.5 due to slow and unreliable reverse DNS.',
      },
    };
  }

  if (lower.startsWith('exists:')) {
    const val = body.slice('exists:'.length).trim();
    return {
      mechanism: { raw: trimmed, qualifier, type: 'exists', value: val, lookupCost: 1 },
    };
  }

  return {
    mechanism: { raw: trimmed, qualifier, type: 'unknown', value: body, lookupCost: 0 },
    syntaxError: `Unrecognized SPF mechanism or modifier "${trimmed}".`,
  };
}

export async function analyzeSpf(
  domain: string,
  provider: DnsProvider,
  prefetchedApexTxt?: string[]
): Promise<{ analysis: SpfAnalysis; findings: SecurityFinding[]; dnsErrors: DnsQueryError[] }> {
  const findings: SecurityFinding[] = [];
  const dnsErrors: DnsQueryError[] = [];

  let txtRecords: string[] = [];
  if (prefetchedApexTxt) {
    txtRecords = prefetchedApexTxt;
  } else {
    const res = await provider.resolveTxt(domain);
    if (!res.ok) {
      if (!isBenignDnsMiss(res.errorCode)) {
        dnsErrors.push({
          hostname: domain,
          recordType: 'TXT',
          code: res.errorCode ?? 'DNS_ERROR',
          message: res.errorMessage ?? 'Failed to resolve TXT records.',
        });
      }
    } else {
      txtRecords = res.records;
    }
  }

  const spfRecords = extractSpfRecords(txtRecords);

  if (spfRecords.length === 0) {
    findings.push({
      id: 'spf-missing',
      category: 'SPF',
      severity: 'high',
      code: 'SPF_MISSING',
      title: 'No SPF TXT record published',
      description: `No TXT record beginning with "v=spf1" was found for ${domain}. Receiving mail servers cannot verify which IP addresses or mail services are authorized to send on behalf of this domain.`,
      recommendation:
        'Publish a single SPF TXT record authorizing only your legitimate mail senders, ending with "~all" during rollout or "-all" once all senders are verified. If this domain does not send email, publish "v=spf1 -all".',
      rfcReference: 'RFC 7208 §3',
      suggestedRecord: {
        host: domain,
        type: 'TXT',
        value: 'v=spf1 -all',
      },
    });

    return {
      analysis: {
        status: 'missing',
        rawRecords: [],
        primaryRecord: null,
        mechanisms: [],
        allQualifier: null,
        dnsLookupCount: 0,
        maxDnsLookups: MAX_RFC_LOOKUPS,
        voidLookupCount: 0,
        maxVoidLookups: MAX_VOID_LOOKUPS,
        hasMultipleRecords: false,
        hasSyntaxErrors: false,
        syntaxErrors: [],
        hasDeprecatedPtr: false,
        hasLoop: false,
        includeTree: null,
        recommendedRecord: 'v=spf1 -all',
      },
      findings,
      dnsErrors,
    };
  }

  const hasMultipleRecords = spfRecords.length > 1;
  if (hasMultipleRecords) {
    findings.push({
      id: 'spf-multiple-records',
      category: 'SPF',
      severity: 'critical',
      code: 'SPF_MULTIPLE_RECORDS',
      title: `Multiple SPF records detected (${spfRecords.length} found)`,
      description: `RFC 7208 strictly prohibits publishing more than one SPF record on a domain. When multiple "v=spf1" TXT records exist, receivers evaluate SPF as PermError and ignore all of them.`,
      recommendation:
        'Consolidate all authorized sending mechanisms into a single TXT record starting with "v=spf1" and remove the duplicate record(s).',
      rfcReference: 'RFC 7208 §3.2',
    });
  }

  const primaryRecord = spfRecords[0].trim();
  const tokens = primaryRecord.split(/\s+/).slice(1); // drop v=spf1
  const mechanisms: SpfMechanism[] = [];
  const syntaxErrors: string[] = [];

  for (const token of tokens) {
    if (!token) continue;
    const { mechanism, syntaxError } = parseMechanism(token);
    mechanisms.push(mechanism);
    if (syntaxError) syntaxErrors.push(syntaxError);
  }

  const allMech = mechanisms.find((m) => m.type === 'all');
  const redirectMech = mechanisms.find((m) => m.type === 'redirect');
  const allQualifier = allMech ? allMech.qualifier : null;
  const hasDeprecatedPtr = mechanisms.some((m) => m.type === 'ptr');

  // Check if mechanisms appear after "all"
  const allIndex = mechanisms.findIndex((m) => m.type === 'all');
  if (allIndex !== -1 && allIndex < mechanisms.length - 1) {
    const trailingNonModifiers = mechanisms.slice(allIndex + 1).filter((m) => m.type !== 'exp');
    if (trailingNonModifiers.length > 0) {
      syntaxErrors.push(
        `Mechanisms appear after "${allMech?.raw}" (${trailingNonModifiers.map((m) => m.raw).join(', ')}) and will never be evaluated.`
      );
    }
  }

  if (allMech && redirectMech) {
    syntaxErrors.push('Both "all" and "redirect=" are present; RFC 7208 ignores "redirect=" when "all" exists.');
  }

  // Recursive DNS lookup evaluation with loop protection
  let totalDnsLookups = 0;
  let totalVoidLookups = 0;
  let hasLoop = false;

  async function traverseDomain(
    targetDomain: string,
    record: string,
    ancestors: Set<string>,
    depth: number
  ): Promise<SpfIncludeNode> {
    const node: SpfIncludeNode = {
      domain: targetDomain,
      record,
      status: 'resolved',
      lookupCount: 0,
      voidLookup: false,
      children: [],
    };

    const parts = record.trim().split(/\s+/).slice(1);
    for (const part of parts) {
      if (!part) continue;
      const { mechanism } = parseMechanism(part);

      if (mechanism.lookupCost === 0) continue;

      totalDnsLookups += 1;
      node.lookupCount += 1;

      if (totalDnsLookups > HARD_LOOKUP_CAP) {
        node.children.push({
          domain: mechanism.value || targetDomain,
          record: null,
          status: 'lookup_cap',
          lookupCount: 0,
          voidLookup: false,
          error: `Stopped expanding beyond ${HARD_LOOKUP_CAP} total DNS lookups to prevent excessive recursion.`,
          children: [],
        });
        continue;
      }

      if (mechanism.type === 'include' || mechanism.type === 'redirect') {
        const nextDomain = mechanism.value;
        if (!nextDomain) continue;

        if (ancestors.has(nextDomain)) {
          hasLoop = true;
          node.children.push({
            domain: nextDomain,
            record: null,
            status: 'loop',
            lookupCount: 0,
            voidLookup: false,
            error: `Circular SPF reference detected back to ${nextDomain}.`,
            children: [],
          });
          continue;
        }

        if (depth >= MAX_RECURSION_DEPTH) {
          node.children.push({
            domain: nextDomain,
            record: null,
            status: 'depth_limit',
            lookupCount: 0,
            voidLookup: false,
            error: `Maximum recursion depth (${MAX_RECURSION_DEPTH}) reached.`,
            children: [],
          });
          continue;
        }

        const childRes = await provider.resolveTxt(nextDomain);
        if (!childRes.ok) {
          const isVoid = isBenignDnsMiss(childRes.errorCode);
          if (isVoid) totalVoidLookups += 1;
          else {
            dnsErrors.push({
              hostname: nextDomain,
              recordType: 'TXT',
              code: childRes.errorCode ?? 'DNS_ERROR',
              message: childRes.errorMessage ?? 'Failed to resolve SPF include.',
            });
          }
          node.children.push({
            domain: nextDomain,
            record: null,
            status: isVoid ? 'missing' : 'error',
            lookupCount: 0,
            voidLookup: isVoid,
            error: isVoid ? `No TXT record found for ${nextDomain}` : childRes.errorMessage,
            children: [],
          });
          continue;
        }

        const childSpfs = extractSpfRecords(childRes.records);
        if (childSpfs.length === 0) {
          totalVoidLookups += 1;
          node.children.push({
            domain: nextDomain,
            record: null,
            status: 'missing',
            lookupCount: 0,
            voidLookup: true,
            error: `Domain ${nextDomain} has TXT records, but none start with v=spf1.`,
            children: [],
          });
          continue;
        }

        const nextAncestors = new Set(ancestors);
        nextAncestors.add(nextDomain);
        const childNode = await traverseDomain(nextDomain, childSpfs[0], nextAncestors, depth + 1);
        node.children.push(childNode);
      } else if (mechanism.type === 'a') {
        const host = mechanism.value.split('/')[0] || targetDomain;
        const [a4, a6] = await Promise.all([provider.resolve4(host), provider.resolve6(host)]);
        if (!a4.ok && !a6.ok && isBenignDnsMiss(a4.errorCode) && isBenignDnsMiss(a6.errorCode)) {
          totalVoidLookups += 1;
        }
      } else if (mechanism.type === 'mx') {
        const host = mechanism.value.split('/')[0] || targetDomain;
        const mxRes = await provider.resolveMx(host);
        if (!mxRes.ok && isBenignDnsMiss(mxRes.errorCode)) {
          totalVoidLookups += 1;
        }
      }
    }

    return node;
  }

  const includeTree = await traverseDomain(domain, primaryRecord, new Set([domain]), 0);

  // Build findings from SPF evaluation
  if (syntaxErrors.length > 0) {
    findings.push({
      id: 'spf-syntax-error',
      category: 'SPF',
      severity: 'high',
      code: 'SPF_SYNTAX_ERROR',
      title: 'SPF syntax or evaluation issue detected',
      description: syntaxErrors.join(' '),
      recommendation:
        'Fix the invalid mechanism or ordering in your SPF TXT record so receiving servers do not return PermError.',
      rfcReference: 'RFC 7208 §4.6',
    });
  }

  if (hasLoop) {
    findings.push({
      id: 'spf-include-loop',
      category: 'SPF',
      severity: 'critical',
      code: 'SPF_LOOP',
      title: 'Circular SPF include/redirect loop detected',
      description:
        'An SPF include or redirect chain loops back to a domain already in the evaluation stack, causing receivers to fail with PermError.',
      recommendation: 'Remove the recursive include/redirect reference from your SPF chain.',
      rfcReference: 'RFC 7208 §4.6.4',
    });
  }

  if (totalDnsLookups > MAX_RFC_LOOKUPS) {
    findings.push({
      id: 'spf-lookup-limit-exceeded',
      category: 'SPF',
      severity: 'critical',
      code: 'SPF_LOOKUP_LIMIT_EXCEEDED',
      title: `SPF exceeds RFC 7208 10-lookup limit (${totalDnsLookups} lookups)`,
      description: `Evaluating ${domain}'s SPF record requires ${totalDnsLookups} DNS-querying mechanisms across its include/redirect chain. RFC 7208 mandates a hard limit of 10 lookups; exceeding it causes receivers to return PermError.`,
      recommendation:
        'Remove unused third-party includes, replace "a"/"mx" mechanisms with explicit IP ranges where stable, or consolidate sending services onto dedicated subdomains.',
      rfcReference: 'RFC 7208 §4.6.4',
    });
  } else if (totalDnsLookups >= 8) {
    findings.push({
      id: 'spf-lookup-near-limit',
      category: 'SPF',
      severity: 'medium',
      code: 'SPF_LOOKUP_NEAR_LIMIT',
      title: `SPF lookup count is close to the 10-lookup ceiling (${totalDnsLookups}/10)`,
      description: `Your SPF record currently triggers ${totalDnsLookups} of the 10 allowed DNS lookups. Adding a single third-party include that expands internally could silently push the record into PermError.`,
      recommendation:
        'Audit existing includes and remove decommissioned senders or move high-volume marketing platforms to dedicated subdomains.',
      rfcReference: 'RFC 7208 §4.6.4',
    });
  }

  if (totalVoidLookups > MAX_VOID_LOOKUPS) {
    findings.push({
      id: 'spf-void-lookups',
      category: 'SPF',
      severity: 'medium',
      code: 'SPF_VOID_LOOKUPS_EXCEEDED',
      title: `SPF triggers ${totalVoidLookups} void DNS lookups (RFC limit: 2)`,
      description:
        'One or more mechanisms reference domains that return NXDOMAIN or empty answers. RFC 7208 §4.6.4 recommends limiting void lookups to 2 before treating SPF as PermError.',
      recommendation: 'Remove broken or retired include targets that no longer resolve to an SPF record.',
      rfcReference: 'RFC 7208 §4.6.4',
    });
  }

  if (hasDeprecatedPtr) {
    findings.push({
      id: 'spf-deprecated-ptr',
      category: 'SPF',
      severity: 'medium',
      code: 'SPF_DEPRECATED_PTR',
      title: 'SPF uses deprecated "ptr" mechanism',
      description:
        'The "ptr" mechanism relies on reverse DNS lookups, which are slow, unreliable, and explicitly discouraged by RFC 7208 §5.5. Many modern receivers ignore or penalize it.',
      recommendation: 'Replace "ptr" with explicit "ip4:", "ip6:", or verified provider "include:" mechanisms.',
      rfcReference: 'RFC 7208 §5.5',
    });
  }

  // Evaluate "all" qualifier
  if (allQualifier === '+') {
    findings.push({
      id: 'spf-plus-all',
      category: 'SPF',
      severity: 'critical',
      code: 'SPF_PERMISSIVE_PLUS_ALL',
      title: 'SPF permits any server on the internet (+all)',
      description:
        'Your SPF record ends with "+all", which explicitly authorizes every IP address worldwide to send email as your domain and effectively disables SPF protection.',
      recommendation: 'Replace "+all" with "~all" (SoftFail) during verification, or "-all" (HardFail) once all legitimate senders are enumerated.',
      rfcReference: 'RFC 7208 §5.1',
      suggestedRecord: {
        host: domain,
        type: 'TXT',
        value: primaryRecord.replace(/\+?all\b/i, '-all'),
      },
    });
  } else if (allQualifier === '?') {
    findings.push({
      id: 'spf-neutral-all',
      category: 'SPF',
      severity: 'high',
      code: 'SPF_NEUTRAL_ALL',
      title: 'SPF uses neutral policy (?all)',
      description:
        'Ending SPF with "?all" tells receivers to make no assertion about unauthorized senders, offering negligible spoofing deterrence.',
      recommendation: 'Transition from "?all" to "~all" or "-all" after verifying all sending infrastructure.',
      rfcReference: 'RFC 7208 §5.1',
      suggestedRecord: {
        host: domain,
        type: 'TXT',
        value: primaryRecord.replace(/\?all\b/i, '~all'),
      },
    });
  } else if (allQualifier === null && !redirectMech) {
    findings.push({
      id: 'spf-missing-all',
      category: 'SPF',
      severity: 'medium',
      code: 'SPF_MISSING_ALL',
      title: 'SPF record has no explicit "all" terminator or "redirect="',
      description:
        'Without a terminal "-all" or "~all" mechanism (or "redirect=" modifier), unmatched senders default to Neutral.',
      recommendation: 'Append "~all" or "-all" to the end of your SPF record.',
      rfcReference: 'RFC 7208 §4.7',
      suggestedRecord: {
        host: domain,
        type: 'TXT',
        value: `${primaryRecord} ~all`,
      },
    });
  } else if (allQualifier === '~') {
    findings.push({
      id: 'spf-softfail-info',
      category: 'SPF',
      severity: 'info',
      code: 'SPF_SOFTFAIL_ACTIVE',
      title: 'SPF uses SoftFail (~all)',
      description:
        'SoftFail (~all) marks unauthorized senders as suspicious without instructing strict rejection at the SPF layer. Paired with an enforced DMARC policy, this is common; consider "-all" if all senders are strictly known.',
      recommendation: 'Monitor DMARC aggregate reports to confirm no legitimate sources are missing, then optionally tighten "~all" to "-all".',
      rfcReference: 'RFC 7208 §2.6.5',
    });
  }

  // Determine SPF status
  const hasCriticalOrHigh = findings.some((f) => f.severity === 'critical' || f.severity === 'high');
  const hasMedium = findings.some((f) => f.severity === 'medium');
  const status = hasCriticalOrHigh ? 'fail' : hasMedium ? 'warning' : 'pass';

  let recommendedRecord: string | null = null;
  if (allQualifier === '+' || allQualifier === '?') {
    recommendedRecord = primaryRecord.replace(/[+?]all\b/i, '~all');
  } else if (allQualifier === null && !redirectMech) {
    recommendedRecord = `${primaryRecord} ~all`;
  }

  return {
    analysis: {
      status,
      rawRecords: spfRecords,
      primaryRecord,
      mechanisms,
      allQualifier,
      dnsLookupCount: totalDnsLookups,
      maxDnsLookups: MAX_RFC_LOOKUPS,
      voidLookupCount: totalVoidLookups,
      maxVoidLookups: MAX_VOID_LOOKUPS,
      hasMultipleRecords,
      hasSyntaxErrors: syntaxErrors.length > 0,
      syntaxErrors,
      hasDeprecatedPtr,
      hasLoop,
      includeTree,
      recommendedRecord,
    },
    findings,
    dnsErrors,
  };
}
