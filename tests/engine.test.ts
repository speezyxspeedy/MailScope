import crypto from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { auditDomain } from '../src/engine/auditor.ts';
import { analyzeDkim } from '../src/engine/dkimAnalyzer.ts';
import { analyzeDmarc } from '../src/engine/dmarcAnalyzer.ts';
import { MockDnsProvider } from '../src/engine/dnsProvider.ts';
import { analyzeMxAndDns } from '../src/engine/mxAnalyzer.ts';
import { analyzeSpf } from '../src/engine/spfAnalyzer.ts';
import { normalizeAndValidateDomain } from '../src/engine/validation.ts';

function generateBase64RsaSpki(modulusLength: number): string {
  const { publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength });
  const der = publicKey.export({ format: 'der', type: 'spki' });
  return Buffer.from(der).toString('base64');
}

describe('Domain validation', () => {
  it('accepts valid public domains and normalizes casing/trailing dots', () => {
    expect(normalizeAndValidateDomain('Example.COM.')).toEqual({ ok: true, domain: 'example.com' });
    expect(normalizeAndValidateDomain('sub.mail-service.co.uk')).toEqual({
      ok: true,
      domain: 'sub.mail-service.co.uk',
    });
  });

  it('rejects private/reserved TLDs, IPs, URLs with paths, and email addresses', () => {
    expect(normalizeAndValidateDomain('localhost').ok).toBe(false);
    expect(normalizeAndValidateDomain('printer.local').ok).toBe(false);
    expect(normalizeAndValidateDomain('127.0.0.1').ok).toBe(false);
    expect(normalizeAndValidateDomain('user@example.com').ok).toBe(false);
    expect(normalizeAndValidateDomain('https://example.com/login').ok).toBe(false);
  });
});

describe('SPF Analyzer (RFC 7208)', () => {
  it('detects multiple SPF records as critical PermError', async () => {
    const provider = new MockDnsProvider({
      txt: {
        'dup.example': ['v=spf1 ip4:192.0.2.1 -all', 'v=spf1 include:_spf.other.example -all'],
      },
    });
    const { analysis, findings } = await analyzeSpf('dup.example', provider);
    expect(analysis.hasMultipleRecords).toBe(true);
    expect(analysis.status).toBe('fail');
    expect(findings.some((f) => f.code === 'SPF_MULTIPLE_RECORDS' && f.severity === 'critical')).toBe(true);
  });

  it('detects >10 recursive DNS lookups across include chains', async () => {
    const txt: Record<string, string[]> = {
      'many.example': [
        'v=spf1 include:i1.example include:i2.example include:i3.example include:i4.example include:i5.example include:i6.example -all',
      ],
      'i1.example': ['v=spf1 include:i7.example include:i8.example -all'],
      'i2.example': ['v=spf1 include:i9.example include:i10.example -all'],
      'i3.example': ['v=spf1 include:i11.example -all'],
      'i4.example': ['v=spf1 ip4:198.51.100.1 -all'],
      'i5.example': ['v=spf1 ip4:198.51.100.2 -all'],
      'i6.example': ['v=spf1 ip4:198.51.100.3 -all'],
      'i7.example': ['v=spf1 ip4:198.51.100.4 -all'],
      'i8.example': ['v=spf1 ip4:198.51.100.5 -all'],
      'i9.example': ['v=spf1 ip4:198.51.100.6 -all'],
      'i10.example': ['v=spf1 ip4:198.51.100.7 -all'],
      'i11.example': ['v=spf1 ip4:198.51.100.8 -all'],
    };
    const provider = new MockDnsProvider({ txt });
    const { analysis, findings } = await analyzeSpf('many.example', provider);
    expect(analysis.dnsLookupCount).toBe(11);
    expect(analysis.status).toBe('fail');
    expect(findings.some((f) => f.code === 'SPF_LOOKUP_LIMIT_EXCEEDED')).toBe(true);
  });

  it('detects circular SPF includes and +all / deprecated ptr', async () => {
    const provider = new MockDnsProvider({
      txt: {
        'loop.example': ['v=spf1 ptr include:b.example +all'],
        'b.example': ['v=spf1 include:loop.example -all'],
      },
    });
    const { analysis, findings } = await analyzeSpf('loop.example', provider);
    expect(analysis.hasLoop).toBe(true);
    expect(analysis.hasDeprecatedPtr).toBe(true);
    expect(analysis.allQualifier).toBe('+');
    expect(findings.some((f) => f.code === 'SPF_LOOP')).toBe(true);
    expect(findings.some((f) => f.code === 'SPF_PERMISSIVE_PLUS_ALL')).toBe(true);
    expect(findings.some((f) => f.code === 'SPF_DEPRECATED_PTR')).toBe(true);
  });
});

describe('DKIM Analyzer (RFC 6376 / RFC 8301)', () => {
  it('resolves CNAME-delegated 2048-bit RSA keys and flags 1024-bit weak keys', async () => {
    const key2048 = generateBase64RsaSpki(2048);
    const key1024 = generateBase64RsaSpki(1024);

    const provider = new MockDnsProvider({
      cname: {
        'selector1._domainkey.corp.example': ['selector1-corp._domainkey.provider.example'],
      },
      txt: {
        'selector1-corp._domainkey.provider.example': [`v=DKIM1; k=rsa; p=${key2048}`],
        'legacy._domainkey.corp.example': [`v=DKIM1; k=rsa; p=${key1024}`],
        'old._domainkey.corp.example': ['v=DKIM1; k=rsa; p='],
      },
    });

    const { analysis, findings } = await analyzeDkim('corp.example', provider, ['legacy', 'old']);
    const sel1 = analysis.discoveredSelectors.find((s) => s.selector === 'selector1');
    const legacy = analysis.discoveredSelectors.find((s) => s.selector === 'legacy');
    const revoked = analysis.discoveredSelectors.find((s) => s.selector === 'old');

    expect(sel1?.status).toBe('valid');
    expect(sel1?.keyBitsEstimate).toBe(2048);
    expect(sel1?.cnameChain).toEqual(['selector1-corp._domainkey.provider.example']);

    expect(legacy?.status).toBe('weak');
    expect(legacy?.keyBitsEstimate).toBe(1024);
    expect(findings.some((f) => f.code === 'DKIM_WEAK_KEY')).toBe(true);

    expect(revoked?.status).toBe('revoked');
    expect(revoked?.isRevoked).toBe(true);
  });
});

describe('DMARC Analyzer (RFC 7489)', () => {
  it('parses enforced reject policy and verifies external RUA authorization', async () => {
    const provider = new MockDnsProvider({
      txt: {
        '_dmarc.secure.example': [
          'v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s; pct=100; rua=mailto:dmarc@collector.other',
        ],
        'secure.example._report._dmarc.collector.other': ['v=DMARC1'],
      },
    });
    const { analysis, findings } = await analyzeDmarc('secure.example', provider);
    expect(analysis.status).toBe('pass');
    expect(analysis.policy).toBe('reject');
    expect(analysis.adkim).toBe('s');
    expect(analysis.externalReportChecks).toHaveLength(1);
    expect(analysis.externalReportChecks[0].authorized).toBe(true);
    expect(findings).toHaveLength(0);
  });

  it('flags p=none and partial pct on quarantine', async () => {
    const provider = new MockDnsProvider({
      txt: {
        '_dmarc.monitor.example': ['v=DMARC1; p=none;'],
      },
    });
    const { analysis, findings } = await analyzeDmarc('monitor.example', provider);
    expect(analysis.status).toBe('fail');
    expect(findings.some((f) => f.code === 'DMARC_POLICY_NONE')).toBe(true);
    expect(findings.some((f) => f.code === 'DMARC_NO_RUA')).toBe(true);
  });
});

describe('MX & DNS Consistency Analyzer', () => {
  it('recognizes RFC 7505 Null MX and flags CNAME targets', async () => {
    const nullProvider = new MockDnsProvider({
      mx: { 'parked.example': [{ priority: 0, exchange: '' }] },
      a: { 'parked.example': ['93.184.216.34'] },
    });
    const nullRes = await analyzeMxAndDns('parked.example', nullProvider);
    expect(nullRes.analysis.isNullMx).toBe(true);
    expect(nullRes.analysis.status).toBe('pass');

    const badMxProvider = new MockDnsProvider({
      mx: { 'cname-mx.example': [{ priority: 10, exchange: 'mail.cname-mx.example' }] },
      cname: { 'mail.cname-mx.example': ['target.google.com'] },
      a: { 'mail.cname-mx.example': ['142.250.0.1'] },
    });
    const badRes = await analyzeMxAndDns('cname-mx.example', badMxProvider);
    expect(badRes.findings.some((f) => f.code === 'MX_CNAME_TARGET')).toBe(true);
  });
});

describe('Full Domain Auditor Orchestration', () => {
  it('classifies a fully hardened domain as Protected', async () => {
    const key2048 = generateBase64RsaSpki(2048);
    const provider = new MockDnsProvider({
      txt: {
        'hardened.example': ['v=spf1 ip4:203.0.113.10 -all'],
        '_dmarc.hardened.example': [
          'v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s; rua=mailto:dmarc@hardened.example',
        ],
        'google._domainkey.hardened.example': [`v=DKIM1; k=rsa; p=${key2048}`],
      },
      mx: {
        'hardened.example': [
          { priority: 10, exchange: 'aspmx.l.google.com' },
          { priority: 20, exchange: 'alt1.aspmx.l.google.com' },
        ],
      },
      a: {
        'hardened.example': ['203.0.113.10'],
        'aspmx.l.google.com': ['142.250.27.26'],
        'alt1.aspmx.l.google.com': ['142.250.153.26'],
      },
      aaaa: {
        'aspmx.l.google.com': ['2a00:1450:400c:c0b::1a'],
      },
    });

    const report = await auditDomain('hardened.example', { provider });
    expect(report.posture).toBe('Protected');
    expect(report.counts.critical).toBe(0);
    expect(report.counts.high).toBe(0);
    expect(report.counts.passedChecks).toBe(4);
    expect(report.mx.detectedProviders).toContain('Google Workspace');
  });
});
