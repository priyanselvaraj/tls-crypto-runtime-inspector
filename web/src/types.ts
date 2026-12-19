export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
export type TlsSourceType = "LIVE_ENDPOINT" | "K8S_MANIFEST";

export interface TlsFindingItem {
  ruleId: string;
  severity: Severity;
  title: string;
  detail: string;
  recommendation: string;
}

export interface TlsInspection {
  id: number;
  environmentName: string;
  sourceType: TlsSourceType;
  target: string;
  port: number | null;
  tlsVersion: string | null;
  cipherSuite: string | null;
  keyExchange: string | null;
  pqcHybridNegotiated: boolean;
  certSubject: string | null;
  certIssuer: string | null;
  certKeyAlgorithm: string | null;
  certKeyBits: number | null;
  certExpiresAt: string | null;
  daysUntilExpiry: number | null;
  quantumReadinessScore: number;
  riskLevel: Severity;
  findings: TlsFindingItem[];
  inspectedAt: string;
}
