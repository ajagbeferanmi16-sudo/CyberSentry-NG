export type ScanType = "url" | "sms" | "email" | "payload";
export type ThreatVerdict = "malicious" | "suspicious" | "safe";
export type ReportStatus = "blocked" | "investigating" | "resolved" | "false_positive";
export type RuleType = "domain" | "url" | "sender_id" | "ip_address" | "keyword";
export type RuleSeverity = "critical" | "high" | "medium";

export const BLUEPRINT_LIMITS = {
  ID_PATTERN: /^[a-zA-Z0-9_-]+$/,
  MAX_ID_LEN: 64,
  MAX_DISPLAY_NAME: 120,
  MAX_ORG_LEN: 120,
  MAX_TARGET_INPUT: 2000,
  MAX_CATEGORY_LEN: 120,
  MAX_SUMMARY_LEN: 1000,
  MAX_CONTEXT_LEN: 1000,
  MAX_ACTION_LEN: 500,
  MAX_AGENCY_LEN: 120,
  MAX_IOC_COUNT: 20,
  MAX_IOC_LEN: 256,
  MAX_PATTERN_LEN: 300,
  MAX_REASON_LEN: 500,
} as const;

export interface UserProfile {
  uid: string;
  email: string;
  displayName: string;
  organization?: string;
  photoURL?: string;
  role: "analyst";
  createdAt: unknown;
  updatedAt: unknown;
}

export interface SuggestedBlockRule {
  ruleType: RuleType;
  pattern: string;
  severity: RuleSeverity;
  reason: string;
}

export interface ThreatAnalysisPayload {
  verdict: ThreatVerdict;
  riskScore: number;
  confidence: number;
  threatCategory: string;
  summary: string;
  nigerianContext: string;
  recommendedAction: string;
  regulatoryAgency: string;
  iocs: string[];
  suggestedBlockRule: SuggestedBlockRule;
}

export interface AnalyzeThreatResponse {
  analysis: ThreatAnalysisPayload;
  blockedByRule: boolean;
  matchedRules: Array<{
    ruleId?: string;
    ruleType: string;
    pattern: string;
    severity: string;
  }>;
}

export interface ThreatReport {
  reportId: string;
  ownerId: string;
  scanType: ScanType;
  targetInput: string;
  verdict: ThreatVerdict;
  riskScore: number;
  confidence: number;
  threatCategory: string;
  summary: string;
  nigerianContext?: string;
  recommendedAction: string;
  iocs: string[];
  blocked: boolean;
  status: ReportStatus;
  regulatoryAgency?: string;
  createdAt: unknown;
  updatedAt: unknown;
}

export interface BlockedRule {
  ruleId: string;
  ownerId: string;
  ruleType: RuleType;
  pattern: string;
  reason: string;
  severity: RuleSeverity;
  active: boolean;
  hitCount: number;
  createdAt: unknown;
  updatedAt: unknown;
}

export interface ExecutiveBriefing {
  headline: string;
  executiveSummary: string;
  containmentSteps: string[];
  ndpaComplianceNote: string;
  escalationGuidance: string;
}

export interface ThreatSample {
  id: string;
  label: string;
  scanType: ScanType;
  content: string;
}

export const NIGERIAN_THREAT_SAMPLES: ThreatSample[] = [
  {
    id: "bvn-smishing",
    label: "BVN Suspension SMS",
    scanType: "sms",
    content:
      "CBN/NIBSS ALERT: Your BVN has been flagged for non-linkage with NIN. Your bank accounts will be restricted within 12 hours. Update immediately at https://nibss-bvn-verify-portal.com.ng/auth to avoid N50,000 penalty.",
  },
  {
    id: "bank-typosquat",
    label: "Spoofed Bank Portal URL",
    scanType: "url",
    content: "https://gtb-online-secure-token.com.ng/internet-banking/login?session=ng8821",
  },
  {
    id: "efcc-bec",
    label: "EFCC / Fintech Phishing Email",
    scanType: "email",
    content:
      "From: compliance@efcc-nigeria-portal.org\nSubject: URGENT: Mandatory Merchant Account Audit - OPay / Moniepoint Settlement Hold\n\nDear Merchant, Your POS settlement of N1,450,000 has been suspended pending NDPA verification. Download the attached verification form or log in via http://moniepoint-merchant-kyc.xyz/verify with your PIN and OTP.",
  },
  {
    id: "safe-domain",
    label: "Legitimate NIBSS Notice",
    scanType: "url",
    content: "https://nibss-plc.com.ng/insights/",
  },
];
