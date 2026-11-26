import { domainToASCII } from 'node:url';
import { z } from 'zod';

const RESERVED_TLDS = new Set([
  'localhost',
  'local',
  'internal',
  'lan',
  'home',
  'arpa',
  'invalid',
  'test',
  'localdomain',
]);

const IPV4_REGEX = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const IPV6_LIKE_REGEX = /^[0-9a-fA-F:]+$/;
const LABEL_REGEX = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const SELECTOR_REGEX = /^[a-z0-9](?:[a-z0-9._-]{0,61}[a-z0-9])?$/;

/**
 * Normalizes and validates a public DNS domain name.
 * Rejects URLs with paths, raw IP addresses, loopback/internal names, and invalid RFC 1035 labels.
 */
export function normalizeAndValidateDomain(input: string): { ok: true; domain: string } | { ok: false; error: string } {
  const trimmed = input.trim().toLowerCase();
  if (!trimmed) {
    return { ok: false, error: 'Domain name is required.' };
  }

  // Strip accidental protocol or trailing slash if user pasted a bare origin, reject paths/queries
  let candidate = trimmed;
  if (candidate.startsWith('http://') || candidate.startsWith('https://')) {
    try {
      const parsed = new URL(candidate);
      if (parsed.pathname && parsed.pathname !== '/') {
        return { ok: false, error: 'Enter a domain name only (for example, example.com), without URL paths.' };
      }
      candidate = parsed.hostname.toLowerCase();
    } catch {
      return { ok: false, error: 'Invalid domain format.' };
    }
  }

  // Remove a single trailing root dot if present
  if (candidate.endsWith('.')) {
    candidate = candidate.slice(0, -1);
  }

  if (candidate.includes('@')) {
    return { ok: false, error: 'Enter a domain name (for example, example.com), not an email address.' };
  }

  if (candidate.includes('/') || candidate.includes(':') || candidate.includes(' ')) {
    return { ok: false, error: 'Domain contains unsupported characters.' };
  }

  const ascii = domainToASCII(candidate);
  if (!ascii) {
    return { ok: false, error: 'Domain could not be converted to a valid ASCII DNS name.' };
  }

  if (ascii.length > 253) {
    return { ok: false, error: 'Domain exceeds maximum DNS length of 253 characters.' };
  }

  if (IPV4_REGEX.test(ascii) || (ascii.includes(':') && IPV6_LIKE_REGEX.test(ascii))) {
    return { ok: false, error: 'IP addresses cannot be audited. Enter a public DNS domain name.' };
  }

  const labels = ascii.split('.');
  if (labels.length < 2) {
    return { ok: false, error: 'Enter a fully qualified domain name including its top-level domain (e.g. example.com).' };
  }

  const tld = labels[labels.length - 1];
  if (RESERVED_TLDS.has(tld)) {
    return { ok: false, error: `Private or reserved domain suffix ".${tld}" is not allowed. Only public DNS domains can be audited.` };
  }

  if (!/^[a-z]{2,63}$|^xn--[a-z0-9-]{2,59}$/.test(tld)) {
    return { ok: false, error: `Invalid top-level domain ".${tld}".` };
  }

  for (const label of labels) {
    if (!LABEL_REGEX.test(label)) {
      return {
        ok: false,
        error: `Invalid DNS label "${label}". Labels must use letters, digits, or internal hyphens (1–63 characters).`,
      };
    }
  }

  return { ok: true, domain: ascii };
}

export function normalizeSelectors(selectors?: string[]): string[] {
  if (!selectors || selectors.length === 0) return [];
  const seen = new Set<string>();
  const cleaned: string[] = [];

  for (const raw of selectors) {
    const val = raw.trim().toLowerCase().replace(/\._domainkey.*$/, '');
    if (!val) continue;
    if (!SELECTOR_REGEX.test(val)) {
      throw new Error(`Invalid DKIM selector "${raw}". Use lowercase letters, digits, dots, underscores, or hyphens.`);
    }
    if (!seen.has(val)) {
      seen.add(val);
      cleaned.push(val);
    }
  }

  return cleaned;
}

export const auditRequestSchema = z.object({
  domain: z
    .string()
    .trim()
    .min(3, 'Enter a valid domain name.')
    .max(255, 'Domain is too long.')
    .superRefine((val, ctx) => {
      const check = normalizeAndValidateDomain(val);
      if (!check.ok) {
        ctx.addIssue({
          code: 'custom',
          message: check.error,
        });
      }
    }),
  dkimSelectors: z
    .array(
      z
        .string()
        .trim()
        .min(1)
        .max(63)
        .regex(SELECTOR_REGEX, 'DKIM selector must contain only lowercase letters, numbers, hyphens, dots, or underscores.')
    )
    .max(20, 'Maximum of 20 custom DKIM selectors per audit.')
    .optional(),
});

export const historyQuerySchema = z.object({
  domain: z.string().trim().max(255).optional(),
  search: z.string().trim().max(120).optional(),
  posture: z.enum(['Protected', 'Partially Configured', 'At Risk', 'DNS Failure']).optional(),
  limit: z.coerce.number().int().min(1).max(200).optional().default(50),
});
