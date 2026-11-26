import dns from 'node:dns/promises';
import type { DnsProvider, DnsResult, MxRecordRaw } from './types.ts';

export interface NodeDnsOptions {
  timeoutMs?: number;
}

function classifyDnsError(err: unknown): { code: string; message: string } {
  if (err && typeof err === 'object') {
    const e = err as { code?: string; message?: string };
    const code = e.code || 'DNS_ERROR';
    const message = e.message || String(err);
    return { code, message };
  }
  return { code: 'DNS_ERROR', message: String(err) };
}

async function withTimeout<T>(promise: Promise<T>, timeoutMs: number, label: string): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => {
          const timeoutErr = new Error(`DNS query timed out after ${timeoutMs}ms (${label})`) as Error & { code: string };
          timeoutErr.code = 'ETIMEOUT';
          reject(timeoutErr);
        }, timeoutMs);
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

export class NodeDnsProvider implements DnsProvider {
  private readonly timeoutMs: number;

  constructor(options: NodeDnsOptions = {}) {
    this.timeoutMs = options.timeoutMs ?? 5000;
  }

  async resolveTxt(hostname: string): Promise<DnsResult<string>> {
    try {
      const chunks = await withTimeout(dns.resolveTxt(hostname), this.timeoutMs, `TXT ${hostname}`);
      // RFC 7208 §3.3: Multiple character-strings within a single TXT record are concatenated without spaces.
      const joined = chunks.map((parts) => parts.join(''));
      return { ok: true, records: joined };
    } catch (err) {
      const { code, message } = classifyDnsError(err);
      return { ok: false, records: [], errorCode: code, errorMessage: message };
    }
  }

  async resolveMx(hostname: string): Promise<DnsResult<MxRecordRaw>> {
    try {
      const records = await withTimeout(dns.resolveMx(hostname), this.timeoutMs, `MX ${hostname}`);
      const normalized = records.map((r) => ({
        exchange: r.exchange.toLowerCase().replace(/\.$/, ''),
        priority: r.priority,
      }));
      return { ok: true, records: normalized };
    } catch (err) {
      const { code, message } = classifyDnsError(err);
      return { ok: false, records: [], errorCode: code, errorMessage: message };
    }
  }

  async resolveCname(hostname: string): Promise<DnsResult<string>> {
    try {
      const records = await withTimeout(dns.resolveCname(hostname), this.timeoutMs, `CNAME ${hostname}`);
      const normalized = records.map((r) => r.toLowerCase().replace(/\.$/, ''));
      return { ok: true, records: normalized };
    } catch (err) {
      const { code, message } = classifyDnsError(err);
      return { ok: false, records: [], errorCode: code, errorMessage: message };
    }
  }

  async resolve4(hostname: string): Promise<DnsResult<string>> {
    try {
      const records = await withTimeout(dns.resolve4(hostname), this.timeoutMs, `A ${hostname}`);
      return { ok: true, records };
    } catch (err) {
      const { code, message } = classifyDnsError(err);
      return { ok: false, records: [], errorCode: code, errorMessage: message };
    }
  }

  async resolve6(hostname: string): Promise<DnsResult<string>> {
    try {
      const records = await withTimeout(dns.resolve6(hostname), this.timeoutMs, `AAAA ${hostname}`);
      return { ok: true, records };
    } catch (err) {
      const { code, message } = classifyDnsError(err);
      return { ok: false, records: [], errorCode: code, errorMessage: message };
    }
  }
}

export interface MockDnsZone {
  txt?: Record<string, string[] | { errorCode: string; errorMessage?: string }>;
  mx?: Record<string, MxRecordRaw[] | { errorCode: string; errorMessage?: string }>;
  cname?: Record<string, string[] | { errorCode: string; errorMessage?: string }>;
  a?: Record<string, string[] | { errorCode: string; errorMessage?: string }>;
  aaaa?: Record<string, string[] | { errorCode: string; errorMessage?: string }>;
}

/**
 * Deterministic in-memory DNS provider strictly for Vitest automated tests.
 */
export class MockDnsProvider implements DnsProvider {
  private readonly zone: MockDnsZone;

  constructor(zone: MockDnsZone) {
    this.zone = zone;
  }

  private lookup<T>(
    table: Record<string, T[] | { errorCode: string; errorMessage?: string }> | undefined,
    hostname: string
  ): DnsResult<T> {
    const key = hostname.toLowerCase().replace(/\.$/, '');
    const entry = table?.[key];
    if (!entry) {
      return { ok: false, records: [], errorCode: 'ENODATA', errorMessage: `No record for ${key}` };
    }
    if (!Array.isArray(entry)) {
      return {
        ok: false,
        records: [],
        errorCode: entry.errorCode,
        errorMessage: entry.errorMessage ?? entry.errorCode,
      };
    }
    return { ok: true, records: entry };
  }

  async resolveTxt(hostname: string): Promise<DnsResult<string>> {
    return this.lookup(this.zone.txt, hostname);
  }

  async resolveMx(hostname: string): Promise<DnsResult<MxRecordRaw>> {
    return this.lookup(this.zone.mx, hostname);
  }

  async resolveCname(hostname: string): Promise<DnsResult<string>> {
    return this.lookup(this.zone.cname, hostname);
  }

  async resolve4(hostname: string): Promise<DnsResult<string>> {
    return this.lookup(this.zone.a, hostname);
  }

  async resolve6(hostname: string): Promise<DnsResult<string>> {
    return this.lookup(this.zone.aaaa, hostname);
  }
}

export function isBenignDnsMiss(errorCode?: string): boolean {
  return errorCode === 'ENODATA' || errorCode === 'ENOTFOUND';
}
