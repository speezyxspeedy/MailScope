import crypto from 'node:crypto';
import { isBenignDnsMiss } from './dnsProvider.ts';
import type {
  DkimAnalysis,
  DkimSelectorResult,
  DnsProvider,
  DnsQueryError,
  SecurityFinding,
} from './types.ts';

export const DEFAULT_DKIM_SELECTORS = [
  'default',
  'google',
  'selector1',
  'selector2',
  'k1',
  'k2',
  's1',
  's2',
  'dkim',
  'mail',
  'mandrill',
  'amazonses',
  'sendgrid',
  'pm',
  'fm1',
  'fm2',
  'zoho',
  'protonmail',
  'resend',
  'postmark',
];

function parseTagList(record: string): Record<string, string> {
  const tags: Record<string, string> = {};
  const segments = record.split(';');
  for (const segment of segments) {
    const trimmed = segment.trim();
    if (!trimmed) continue;
    const eqIndex = trimmed.indexOf('=');
    if (eqIndex === -1) continue;
    const key = trimmed.slice(0, eqIndex).trim().toLowerCase();
    const value = trimmed.slice(eqIndex + 1).trim();
    if (key) {
      tags[key] = value;
    }
  }
  return tags;
}

/**
 * Computes exact RSA modulus bit length or Ed25519 key size from a DKIM base64 public key.
 */
export function estimateDkimKeyBits(base64Key: string, keyType: string): number | null {
  const cleaned = base64Key.replace(/\s+/g, '');
  if (!cleaned) return null;

  if (keyType === 'ed25519') {
    const buf = Buffer.from(cleaned, 'base64');
    return buf.length === 32 ? 256 : buf.length * 8;
  }

  try {
    const der = Buffer.from(cleaned, 'base64');
    if (der.length < 32) return null;

    const pubKey = crypto.createPublicKey({
      key: der,
      format: 'der',
      type: 'spki',
    });

    const details = pubKey.asymmetricKeyDetails;
    if (details && typeof details.modulusLength === 'number') {
      return details.modulusLength;
    }
  } catch {
    // Fallback heuristic if key is raw PKCS#1 or slightly non-standard DER
    try {
      const der = Buffer.from(cleaned, 'base64');
      if (der.length >= 500) return 4096;
      if (der.length >= 250) return 2048;
      if (der.length >= 120) return 1024;
      if (der.length >= 60) return 512;
    } catch {
      return null;
    }
  }

  return null;
}

async function inspectSelector(
  domain: string,
  selector: string,
  provider: DnsProvider,
  dnsErrors: DnsQueryError[]
): Promise<DkimSelectorResult> {
  const fqdn = `${selector}._domainkey.${domain}`;
  const cnameChain: string[] = [];

  // Check if selector is CNAME-delegated (common in Microsoft 365, SendGrid, Mailchimp, etc.)
  let currentHost = fqdn;
  const visited = new Set<string>([fqdn]);
  for (let hop = 0; hop < 4; hop++) {
    const cnameRes = await provider.resolveCname(currentHost);
    if (!cnameRes.ok || cnameRes.records.length === 0) break;
    const target = cnameRes.records[0];
    if (visited.has(target)) break;
    visited.add(target);
    cnameChain.push(target);
    currentHost = target;
  }

  const txtRes = await provider.resolveTxt(currentHost);
  if (!txtRes.ok) {
    if (!isBenignDnsMiss(txtRes.errorCode)) {
      dnsErrors.push({
        hostname: currentHost,
        recordType: 'TXT',
        code: txtRes.errorCode ?? 'DNS_ERROR',
        message: txtRes.errorMessage ?? 'Failed to resolve DKIM TXT record.',
      });
    }
    return {
      selector,
      fqdn,
      found: false,
      cnameChain,
      rawRecord: null,
      version: null,
      keyType: null,
      publicKeyBase64: null,
      keyBitsEstimate: null,
      isRevoked: false,
      isTestingMode: false,
      tags: {},
      status: 'not_found',
      notes: cnameChain.length > 0 ? ['CNAME delegation exists, but target TXT record did not resolve.'] : [],
    };
  }

  // Pick the DKIM record (prefer v=DKIM1 or a record containing p=)
  const rawRecord =
    txtRes.records.find((r) => /(?:^|;\s*)v\s*=\s*DKIM1\b/i.test(r)) ??
    txtRes.records.find((r) => /(?:^|;\s*)p\s*=/i.test(r)) ??
    null;

  if (!rawRecord) {
    return {
      selector,
      fqdn,
      found: false,
      cnameChain,
      rawRecord: null,
      version: null,
      keyType: null,
      publicKeyBase64: null,
      keyBitsEstimate: null,
      isRevoked: false,
      isTestingMode: false,
      tags: {},
      status: 'not_found',
      notes: [],
    };
  }

  const tags = parseTagList(rawRecord);
  const version = tags['v'] ?? null;
  const keyType = (tags['k'] ?? 'rsa').toLowerCase();
  const hasPTag = Object.prototype.hasOwnProperty.call(tags, 'p');
  const publicKeyBase64 = hasPTag ? tags['p'].replace(/\s+/g, '') : null;
  const isRevoked = hasPTag && publicKeyBase64 === '';
  const flags = (tags['t'] ?? '').split(':').map((f) => f.trim().toLowerCase());
  const isTestingMode = flags.includes('y');

  const notes: string[] = [];
  let keyBitsEstimate: number | null = null;
  let status: DkimSelectorResult['status'] = 'valid';

  if (version && version.toUpperCase() !== 'DKIM1') {
    notes.push(`Unexpected DKIM version "${version}" (expected DKIM1).`);
    status = 'invalid';
  }

  if (!hasPTag) {
    notes.push('Missing required "p=" public key tag.');
    status = 'invalid';
  } else if (isRevoked) {
    notes.push('Empty "p=" value indicates this selector key has been intentionally revoked.');
    status = 'revoked';
  } else if (publicKeyBase64) {
    keyBitsEstimate = estimateDkimKeyBits(publicKeyBase64, keyType);
    if (keyType === 'rsa' && keyBitsEstimate !== null && keyBitsEstimate < 1024) {
      notes.push(`RSA key length (${keyBitsEstimate}-bit) is cryptographically broken and insecure.`);
      status = 'weak';
    } else if (keyType === 'rsa' && keyBitsEstimate !== null && keyBitsEstimate < 2048) {
      notes.push(`RSA key length (${keyBitsEstimate}-bit) is below the modern 2048-bit recommendation (RFC 8301).`);
      status = 'weak';
    } else if (keyBitsEstimate === null) {
      notes.push('Public key could not be decoded as a standard DER SubjectPublicKeyInfo key.');
      status = 'invalid';
    }
  }

  if (isTestingMode && status === 'valid') {
    notes.push('Testing flag "t=y" is active; receivers may treat DKIM failures as unsigned.');
    status = 'testing';
  }

  if (cnameChain.length > 0) {
    notes.push(`Delegated via CNAME to ${cnameChain[cnameChain.length - 1]}.`);
  }

  return {
    selector,
    fqdn,
    found: true,
    cnameChain,
    rawRecord,
    version: version ?? 'DKIM1 (implicit)',
    keyType,
    publicKeyBase64,
    keyBitsEstimate,
    isRevoked,
    isTestingMode,
    tags,
    status,
    notes,
  };
}

export async function analyzeDkim(
  domain: string,
  provider: DnsProvider,
  customSelectors: string[] = []
): Promise<{ analysis: DkimAnalysis; findings: SecurityFinding[]; dnsErrors: DnsQueryError[] }> {
  const findings: SecurityFinding[] = [];
  const dnsErrors: DnsQueryError[] = [];

  const selectorSet = new Set<string>([...customSelectors, ...DEFAULT_DKIM_SELECTORS]);
  const selectorsToCheck = Array.from(selectorSet);

  const results = await Promise.all(
    selectorsToCheck.map((selector) => inspectSelector(domain, selector, provider, dnsErrors))
  );

  const discovered = results.filter((r) => r.found);
  const validSelectors = discovered.filter((r) => r.status === 'valid');
  const weakSelectors = discovered.filter((r) => r.status === 'weak');
  const testingSelectors = discovered.filter((r) => r.status === 'testing');
  const invalidSelectors = discovered.filter((r) => r.status === 'invalid');

  if (discovered.length === 0) {
    findings.push({
      id: 'dkim-no-selectors-found',
      category: 'DKIM',
      severity: 'medium',
      code: 'DKIM_NO_SELECTORS_DISCOVERED',
      title: `No DKIM records discovered across ${selectorsToCheck.length} checked selectors`,
      description: `Because DNS does not provide a mechanism to enumerate arbitrary DKIM selectors, MailScope queried ${selectorsToCheck.length} common and user-provided selector names under ._domainkey.${domain} and found no published DKIM TXT records.`,
      recommendation:
        'If you already sign outbound email using a custom selector (for example from a dedicated ESP), re-run the audit with your exact selector name. Otherwise, enable DKIM signing in your mail provider and publish the generated public key record.',
      rfcReference: 'RFC 6376 §3.6',
    });
  } else {
    for (const sel of weakSelectors) {
      const isCriticallyWeak = sel.keyBitsEstimate !== null && sel.keyBitsEstimate < 1024;
      findings.push({
        id: `dkim-weak-key-${sel.selector}`,
        category: 'DKIM',
        severity: isCriticallyWeak ? 'high' : 'medium',
        code: 'DKIM_WEAK_KEY',
        title: `DKIM selector "${sel.selector}" uses a weak ${sel.keyBitsEstimate ?? 'unknown'}-bit RSA key`,
        description: `The DKIM public key at ${sel.fqdn} uses a ${sel.keyBitsEstimate}-bit RSA modulus. RFC 8301 recommends 2048-bit RSA keys (or Ed25519) for cryptographic durability.`,
        recommendation: `Rotate selector "${sel.selector}" to a 2048-bit RSA key via a new selector, switch signing, and revoke the old key once propagation completes.`,
        rfcReference: 'RFC 8301 §3.2',
      });
    }

    for (const sel of testingSelectors) {
      findings.push({
        id: `dkim-testing-${sel.selector}`,
        category: 'DKIM',
        severity: 'low',
        code: 'DKIM_TESTING_MODE',
        title: `DKIM selector "${sel.selector}" has testing mode enabled (t=y)`,
        description: `The record at ${sel.fqdn} contains "t=y", instructing receivers not to treat verification failures differently from unsigned mail.`,
        recommendation: 'Remove "t=y" from the DKIM TXT record once outbound DKIM signing is verified in production.',
        rfcReference: 'RFC 6376 §3.6.1',
      });
    }

    for (const sel of invalidSelectors) {
      findings.push({
        id: `dkim-invalid-${sel.selector}`,
        category: 'DKIM',
        severity: 'high',
        code: 'DKIM_INVALID_RECORD',
        title: `DKIM selector "${sel.selector}" has a malformed TXT record`,
        description: `The record at ${sel.fqdn} failed syntax or key decoding validation: ${sel.notes.join(' ')}`,
        recommendation: 'Regenerate and republish the DKIM TXT record from your email provider, ensuring multi-chunk TXT strings are properly concatenated without stray characters.',
        rfcReference: 'RFC 6376 §3.6.1',
      });
    }

    if (validSelectors.length === 0 && discovered.every((r) => r.status === 'revoked')) {
      findings.push({
        id: 'dkim-only-revoked',
        category: 'DKIM',
        severity: 'medium',
        code: 'DKIM_ALL_DISCOVERED_REVOKED',
        title: 'Only revoked DKIM selectors were found',
        description: `All discovered selector records (${discovered.map((d) => d.selector).join(', ')}) contain an empty "p=" tag, indicating revoked keys.`,
        recommendation: 'Verify your active signing selector and supply it in the custom selector field if it uses a non-standard name.',
        rfcReference: 'RFC 6376 §3.6.1',
      });
    }
  }

  let status: DkimAnalysis['status'] = 'not_found';
  if (discovered.length === 0) {
    status = 'not_found';
  } else if (invalidSelectors.length > 0 || weakSelectors.some((s) => (s.keyBitsEstimate ?? 2048) < 1024)) {
    status = 'fail';
  } else if (validSelectors.length > 0 && weakSelectors.length === 0 && testingSelectors.length === 0) {
    status = 'pass';
  } else if (validSelectors.length > 0 || weakSelectors.length > 0 || testingSelectors.length > 0) {
    status = 'warning';
  } else {
    status = 'warning';
  }

  return {
    analysis: {
      status,
      checkedSelectors: selectorsToCheck,
      customSelectors,
      discoveredSelectors: discovered,
      dnsErrors,
    },
    findings,
    dnsErrors,
  };
}
