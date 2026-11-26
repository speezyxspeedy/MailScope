export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type FindingCategory = 'SPF' | 'DKIM' | 'DMARC' | 'MX' | 'DNS';

export type ProtocolStatus = 'pass' | 'warning' | 'fail' | 'missing' | 'not_found';

export type OverallPosture = 'Protected' | 'Partially Configured' | 'At Risk' | 'DNS Failure';

export interface SecurityFinding {
  id: string;
  category: FindingCategory;
  severity: Severity;
  code: string;
  title: string;
  description: string;
  recommendation: string;
  rfcReference?: string;
  suggestedRecord?: {
    host: string;
    type: 'TXT' | 'MX' | 'CNAME';
    value: string;
  };
}

export interface DnsQueryError {
  hostname: string;
  recordType: 'TXT' | 'MX' | 'CNAME' | 'A' | 'AAAA';
  code: string;
  message: string;
}

export interface DnsResult<T> {
  ok: boolean;
  records: T[];
  errorCode?: string;
  errorMessage?: string;
}

export interface MxRecordRaw {
  exchange: string;
  priority: number;
}

export interface DnsProvider {
  resolveTxt(hostname: string): Promise<DnsResult<string>>;
  resolveMx(hostname: string): Promise<DnsResult<MxRecordRaw>>;
  resolveCname(hostname: string): Promise<DnsResult<string>>;
  resolve4(hostname: string): Promise<DnsResult<string>>;
  resolve6(hostname: string): Promise<DnsResult<string>>;
}

export interface SpfMechanism {
  raw: string;
  qualifier: '+' | '-' | '~' | '?';
  type: 'all' | 'include' | 'a' | 'mx' | 'ip4' | 'ip6' | 'exists' | 'ptr' | 'redirect' | 'exp' | 'unknown';
  value: string;
  lookupCost: number;
  note?: string;
}

export interface SpfIncludeNode {
  domain: string;
  record: string | null;
  status: 'resolved' | 'missing' | 'loop' | 'error' | 'depth_limit' | 'lookup_cap';
  lookupCount: number;
  voidLookup: boolean;
  error?: string;
  children: SpfIncludeNode[];
}

export interface SpfAnalysis {
  status: ProtocolStatus;
  rawRecords: string[];
  primaryRecord: string | null;
  mechanisms: SpfMechanism[];
  allQualifier: '+' | '-' | '~' | '?' | null;
  dnsLookupCount: number;
  maxDnsLookups: number;
  voidLookupCount: number;
  maxVoidLookups: number;
  hasMultipleRecords: boolean;
  hasSyntaxErrors: boolean;
  syntaxErrors: string[];
  hasDeprecatedPtr: boolean;
  hasLoop: boolean;
  includeTree: SpfIncludeNode | null;
  recommendedRecord: string | null;
}

export interface DkimSelectorResult {
  selector: string;
  fqdn: string;
  found: boolean;
  cnameChain: string[];
  rawRecord: string | null;
  version: string | null;
  keyType: string | null;
  publicKeyBase64: string | null;
  keyBitsEstimate: number | null;
  isRevoked: boolean;
  isTestingMode: boolean;
  tags: Record<string, string>;
  status: 'valid' | 'weak' | 'revoked' | 'testing' | 'invalid' | 'not_found';
  notes: string[];
}

export interface DkimAnalysis {
  status: ProtocolStatus;
  checkedSelectors: string[];
  customSelectors: string[];
  discoveredSelectors: DkimSelectorResult[];
  dnsErrors: DnsQueryError[];
}

export interface DmarcTag {
  key: string;
  value: string;
  description: string;
  valid: boolean;
}

export interface DmarcExternalReportCheck {
  uri: string;
  reportDomain: string;
  authorized: boolean;
  recordChecked: string;
  error?: string;
}

export interface DmarcAnalysis {
  status: ProtocolStatus;
  fqdn: string;
  rawRecords: string[];
  primaryRecord: string | null;
  hasMultipleRecords: boolean;
  policy: 'none' | 'quarantine' | 'reject' | null;
  subdomainPolicy: 'none' | 'quarantine' | 'reject' | null;
  percentage: number;
  adkim: 'r' | 's';
  aspf: 'r' | 's';
  rua: string[];
  ruf: string[];
  fo: string | null;
  ri: number | null;
  tags: DmarcTag[];
  externalReportChecks: DmarcExternalReportCheck[];
  recommendedRecord: string;
}

export interface MxExchangeAnalysis {
  priority: number;
  exchange: string;
  provider: string | null;
  ipv4: string[];
  ipv6: string[];
  isCname: boolean;
  cnameTarget: string | null;
  resolvable: boolean;
  error?: string;
}

export interface MxAnalysis {
  status: ProtocolStatus;
  isNullMx: boolean;
  records: MxExchangeAnalysis[];
  detectedProviders: string[];
  hasIpv6: boolean;
  hasRedundancy: boolean;
  apexA: string[];
  apexAAAA: string[];
  apexCname: string[];
  otherTxtRecords: string[];
  dnsErrors: DnsQueryError[];
}

export interface AuditCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  passedChecks: number;
}

export interface AuditReport {
  id?: string;
  domain: string;
  auditedAt: string;
  durationMs: number;
  posture: OverallPosture;
  counts: AuditCounts;
  spf: SpfAnalysis;
  dkim: DkimAnalysis;
  dmarc: DmarcAnalysis;
  mx: MxAnalysis;
  findings: SecurityFinding[];
  dnsErrors: DnsQueryError[];
}

export interface AuditSummary {
  id: string;
  domain: string;
  posture: OverallPosture;
  spfStatus: ProtocolStatus;
  dkimStatus: ProtocolStatus;
  dmarcStatus: ProtocolStatus;
  mxStatus: ProtocolStatus;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  spfLookups: number;
  dmarcPolicy: string | null;
  durationMs: number;
  createdAt: string;
}

export interface DomainOverviewItem {
  domain: string;
  auditCount: number;
  latestAudit: AuditSummary;
  previousAudit: AuditSummary | null;
}

export interface OverviewStats {
  totalDomains: number;
  totalAudits: number;
  postureBreakdown: Record<OverallPosture, number>;
  severityTotals: {
    critical: number;
    high: number;
    medium: number;
    low: number;
  };
  protocolCoverage: {
    spfValid: number;
    dkimFound: number;
    dmarcEnforced: number;
    mxConfigured: number;
  };
  recentAudits: AuditSummary[];
  domains: DomainOverviewItem[];
}
