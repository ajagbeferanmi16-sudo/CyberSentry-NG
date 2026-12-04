import React from "react";
import { ArrowRight, ShieldAlert, Globe, MessageSquareWarning, MailWarning, Shield } from "lucide-react";
import { useAuth } from "../context/AuthContext";
import { ScanType } from "../types/security";

interface OverviewSectionProps {
  onLaunchScanner: (preset?: { scanType: ScanType; content: string }) => void;
  onNavigateReports: () => void;
}

const NIGERIAN_THREAT_VECTORS: Array<{
  title: string;
  description: string;
  agency: string;
  scanType: ScanType;
  sample: string;
  icon: React.ComponentType<{ className?: string }>;
}> = [
  {
    title: "BVN & NIN Credential Smishing",
    description:
      "Detects fraudulent SMS and WhatsApp alerts threatening account restriction unless BVN, NIN, or ATM PINs are entered on spoofed portals.",
    agency: "CBN / NIBSS",
    scanType: "sms",
    sample:
      "CBN/NIBSS ALERT: Your BVN has been flagged for non-linkage with NIN. Your bank accounts will be restricted within 12 hours. Update immediately at https://nibss-bvn-verify-portal.com.ng/auth to avoid N50,000 penalty.",
    icon: MessageSquareWarning,
  },
  {
    title: "Typosquatted .NG Banking Domains",
    description:
      "Flags lookalike domains imitating GTBank, Zenith, Access, UBA, OPay, and PalmPay internet banking portals before credentials are submitted.",
    agency: "ngCERT / NITDA",
    scanType: "url",
    sample: "https://gtb-online-secure-token.com.ng/internet-banking/login?session=ng8821",
    icon: Globe,
  },
  {
    title: "Fintech & Regulatory Impersonation BEC",
    description:
      "Identifies business email compromise and POS settlement freeze scams impersonating EFCC, FIRS, or Nigerian payment processors.",
    agency: "EFCC Cybercrime",
    scanType: "email",
    sample:
      "From: compliance@efcc-nigeria-portal.org\nSubject: URGENT: Mandatory Merchant Account Audit - OPay / Moniepoint Settlement Hold\n\nDear Merchant, Your POS settlement of N1,450,000 has been suspended pending NDPA verification. Log in via http://moniepoint-merchant-kyc.xyz/verify with your PIN and OTP.",
    icon: MailWarning,
  },
  {
    title: "Malicious Payload & Token Harvesting",
    description:
      "Inspects suspicious script payloads, obfuscated redirects, and unauthorized webhook exfiltration patterns targeting local APIs.",
    agency: "ngCERT / NITDA",
    scanType: "payload",
    sample:
      'POST /api/otp-relay HTTP/1.1\nHost: lagos-token-sync.xyz\n{"bvn":"22190488112","otp":"482910","forwardTo":"telegram_bot_991"}',
    icon: ShieldAlert,
  },
];

export function OverviewSection({
  onLaunchScanner,
  onNavigateReports,
}: OverviewSectionProps) {
  const { user, reports, rules } = useAuth();

  const totalInspected = reports.length;
  const blockedCount = reports.filter((r) => r.blocked || r.status === "blocked").length;
  const activeRuleCount = rules.filter((r) => r.active).length;
  const totalRuleHits = rules.reduce((acc, r) => acc + (r.hitCount || 0), 0);

  return (
    <div className="space-y-10">
      {/* 2-Column Hero Split */}
      <section className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
        <div className="lg:col-span-7 bg-[#111822] border border-slate-800 rounded-xl p-8 flex flex-col justify-between space-y-6">
          <div className="space-y-4">
            <p className="text-xs font-medium text-emerald-400">
              Nigeria Cyber Threat Intelligence · Real-Time Phishing Defense
            </p>
            <h1 className="font-display text-3xl sm:text-4xl lg:text-[42px] font-bold tracking-tight text-slate-100 leading-[1.15] text-balance">
              Detect and block Nigerian phishing and cyber threats in real time
            </h1>
            <p className="text-base text-slate-300 leading-relaxed max-w-2xl">
              CyberSentry NG pairs server-side Gemini AI forensic inspection with user-enforced firewall blocklists to stop BVN/NIN smishing, spoofed banking portals, and malicious payloads before impact.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-4 pt-2">
            <button
              type="button"
              onClick={() => onLaunchScanner()}
              className="inline-flex items-center gap-2 px-5 py-3 text-sm font-semibold text-slate-950 bg-emerald-500 hover:bg-emerald-400 rounded-lg transition-colors whitespace-nowrap shrink-0"
            >
              Inspect URL or Message
              <ArrowRight className="w-4 h-4" />
            </button>
            <button
              type="button"
              onClick={onNavigateReports}
              className="px-4 py-3 text-sm font-medium text-slate-200 hover:text-white border border-slate-700 hover:border-slate-500 rounded-lg transition-colors whitespace-nowrap shrink-0"
            >
              View Threat Reports
            </button>
          </div>
        </div>

        <div className="lg:col-span-5 relative rounded-xl overflow-hidden border border-slate-800 bg-[#111822] min-h-[260px]">
          <div className="absolute inset-0 bg-gradient-to-br from-emerald-950/50 via-[#0B0F14] to-slate-900 flex items-center justify-center">
            <Shield className="w-14 h-14 text-emerald-500/30" />
          </div>
          <img
            src="/src/assets/images/hero_lagos_cyber_ops_1796382758512.jpg"
            alt="Victoria Island Lagos financial district dusk skyline"
            referrerPolicy="no-referrer"
            className="relative z-10 w-full h-full lg:h-full object-cover"
          />
          <div className="absolute inset-0 z-20 bg-gradient-to-t from-[#0B0F14]/90 via-[#0B0F14]/35 to-transparent flex flex-col justify-end p-6">
            <p className="text-xs font-medium text-emerald-400">Lagos Cyber Operations</p>
            <p className="text-sm text-slate-200 mt-1">
              Built for Nigerian fintechs, enterprise SOCs, and digital banking defense.
            </p>
          </div>
        </div>
      </section>

      {/* 4-Column Full-Width KPI Strip */}
      <section
        className="grid grid-cols-2 lg:grid-cols-4 gap-4"
        aria-label="Security posture metrics"
      >
        <div className="bg-[#111822] border border-slate-800 rounded-xl p-5">
          <p className="text-xs text-slate-400">Threats Inspected</p>
          <p className="text-2xl font-bold font-mono tabular-nums text-slate-100 mt-2">
            {user ? totalInspected : 0}
          </p>
          <p className="text-xs text-slate-500 mt-1">
            {user ? "Saved in workspace" : "Sign in to persist"}
          </p>
        </div>

        <div className="bg-[#111822] border border-slate-800 rounded-xl p-5">
          <p className="text-xs text-slate-400">Threats Blocked</p>
          <p className="text-2xl font-bold font-mono tabular-nums text-red-400 mt-2">
            {user ? blockedCount : 0}
          </p>
          <p className="text-xs text-slate-500 mt-1">Confirmed incidents</p>
        </div>

        <div className="bg-[#111822] border border-slate-800 rounded-xl p-5">
          <p className="text-xs text-slate-400">Active Blocklist Rules</p>
          <p className="text-2xl font-bold font-mono tabular-nums text-emerald-400 mt-2">
            {user ? activeRuleCount : 0}
          </p>
          <p className="text-xs text-slate-500 mt-1">Real-time shield</p>
        </div>

        <div className="bg-[#111822] border border-slate-800 rounded-xl p-5">
          <p className="text-xs text-slate-400">Rule Block Hits</p>
          <p className="text-2xl font-bold font-mono tabular-nums text-slate-100 mt-2">
            {user ? totalRuleHits : 0}
          </p>
          <p className="text-xs text-slate-500 mt-1">Auto-blocked matches</p>
        </div>
      </section>

      {/* Nigerian Threat Vector Grid + Inspection Node Hardware Visual */}
      <section className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
        <div className="lg:col-span-8 space-y-4">
          <div>
            <h2 className="text-xl font-semibold text-slate-100">
              Active Nigerian Threat Scenarios
            </h2>
            <p className="text-sm text-slate-400 mt-1">
              Select any regional threat vector below to pre-load a forensic sample into the live AI detector.
            </p>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            {NIGERIAN_THREAT_VECTORS.map((vec) => {
              const Icon = vec.icon;
              return (
                <button
                  key={vec.title}
                  type="button"
                  onClick={() =>
                    onLaunchScanner({ scanType: vec.scanType, content: vec.sample })
                  }
                  className="text-left bg-[#111822] hover:bg-[#161F2C] border border-slate-800 hover:border-emerald-700/70 rounded-xl p-5 transition-colors space-y-2.5 group"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs text-slate-400">{vec.agency}</span>
                    <Icon className="w-4 h-4 text-emerald-400 shrink-0" />
                  </div>
                  <h3 className="text-base font-semibold text-slate-100 group-hover:text-emerald-300 transition-colors">
                    {vec.title}
                  </h3>
                  <p className="text-xs text-slate-400 leading-relaxed">
                    {vec.description}
                  </p>
                </button>
              );
            })}
          </div>
        </div>

        <div className="lg:col-span-4 bg-[#111822] border border-slate-800 rounded-xl overflow-hidden flex flex-col">
          <div className="relative h-48 bg-[#0B0F14]">
            <div className="absolute inset-0 bg-gradient-to-br from-slate-900 to-emerald-950/30 flex items-center justify-center">
              <Shield className="w-10 h-10 text-emerald-500/30" />
            </div>
            <img
              src="/src/assets/images/banner_threat_shield_1796382758461.jpg"
              alt="CyberSentry NG deep packet inspection hardware node"
              referrerPolicy="no-referrer"
              className="relative z-10 w-full h-full object-cover"
            />
          </div>
          <div className="p-6 flex-1 flex flex-col justify-between space-y-4">
            <div className="space-y-2">
              <h3 className="text-base font-semibold text-slate-100">
                Hybrid Rule + AI Defense
              </h3>
              <p className="text-xs text-slate-400 leading-relaxed">
                Every scanned artifact is checked instantaneously against your persisted Firestore blocklist before deep Gemini AI classification extracts IOCs and NDPA escalation guidance.
              </p>
            </div>
            <button
              type="button"
              onClick={() => onLaunchScanner()}
              className="w-full py-2.5 px-4 text-xs font-semibold text-slate-100 bg-[#1A2432] hover:bg-[#233042] border border-slate-700 rounded-lg transition-colors"
            >
              Start Live Inspection
            </button>
          </div>
        </div>
      </section>
    </div>
  );
}
