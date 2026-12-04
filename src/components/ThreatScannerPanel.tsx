import React, { useState, useEffect } from "react";
import {
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  Search,
  Ban,
  FilePlus2,
  CheckCircle2,
  Loader2,
  Globe,
  MessageSquareWarning,
  MailWarning,
  Terminal,
} from "lucide-react";
import { useAuth } from "../context/AuthContext";
import {
  AnalyzeThreatResponse,
  BLUEPRINT_LIMITS,
  NIGERIAN_THREAT_SAMPLES,
  ScanType,
} from "../types/security";

interface ThreatScannerPanelProps {
  initialInput?: string;
  initialScanType?: ScanType;
  onReportSaved?: () => void;
}

const SCAN_MODES: Array<{ id: ScanType; label: string; icon: React.ComponentType<{ className?: string }>; placeholder: string }> = [
  {
    id: "url",
    label: "URL / Domain",
    icon: Globe,
    placeholder: "Paste suspicious URL or domain (e.g., https://nibss-bvn-verify-portal.com.ng/auth)",
  },
  {
    id: "sms",
    label: "SMS / WhatsApp",
    icon: MessageSquareWarning,
    placeholder: "Paste suspicious Nigerian bank alert, BVN/NIN SMS, or WhatsApp message...",
  },
  {
    id: "email",
    label: "Email Body",
    icon: MailWarning,
    placeholder: "Paste email headers, sender address, subject, and body content...",
  },
  {
    id: "payload",
    label: "Payload / Log",
    icon: Terminal,
    placeholder: "Paste suspicious script, HTTP request log, or IOC payload...",
  },
];

export function ThreatScannerPanel({
  initialInput,
  initialScanType,
  onReportSaved,
}: ThreatScannerPanelProps) {
  const {
    user,
    rules,
    signInWithGoogle,
    saveThreatReport,
    createBlockRule,
    recordRuleHit,
  } = useAuth();

  const [scanType, setScanType] = useState<ScanType>(initialScanType || "sms");
  const [targetInput, setTargetInput] = useState<string>(initialInput || "");
  const [analyzing, setAnalyzing] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [result, setResult] = useState<AnalyzeThreatResponse | null>(null);
  const [actionBusy, setActionBusy] = useState(false);
  const [actionSuccess, setActionSuccess] = useState<string | null>(null);

  useEffect(() => {
    if (initialInput !== undefined) {
      setTargetInput(initialInput);
    }
  }, [initialInput]);

  useEffect(() => {
    if (initialScanType) {
      setScanType(initialScanType);
    }
  }, [initialScanType]);

  const activeRules = rules.filter((r) => r.active);

  const runAnalysis = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    const trimmed = targetInput.trim();
    if (!trimmed) {
      setErrorMsg("Enter a URL, message, email, or payload to inspect.");
      return;
    }

    setAnalyzing(true);
    setErrorMsg(null);
    setActionSuccess(null);

    try {
      const response = await fetch("/api/analyze-threat", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          scanType,
          targetInput: trimmed.slice(0, BLUEPRINT_LIMITS.MAX_TARGET_INPUT),
          activeRules: activeRules.map((r) => ({
            ruleId: r.ruleId,
            ruleType: r.ruleType,
            pattern: r.pattern,
            severity: r.severity,
          })),
        }),
      });

      const data = await response.json();
      if (!response.ok) {
        throw new Error(data.error || "Threat inspection failed.");
      }

      const typed = data as AnalyzeThreatResponse;
      setResult(typed);

      if (typed.blockedByRule && user && typed.matchedRules.length > 0) {
        for (const matched of typed.matchedRules) {
          if (matched.ruleId) {
            recordRuleHit(matched.ruleId).catch(() => {});
          }
        }
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to inspect target.");
    } finally {
      setAnalyzing(false);
    }
  };

  const handleSaveAndBlock = async (shouldBlock: boolean) => {
    if (!result) return;
    setActionBusy(true);
    setErrorMsg(null);
    setActionSuccess(null);

    try {
      let currentUser = user;
      if (!currentUser) {
        currentUser = await signInWithGoogle();
        if (!currentUser) {
          setActionBusy(false);
          return;
        }
      }

      const { analysis } = result;
      const reportStatus = shouldBlock || result.blockedByRule ? "blocked" : "investigating";

      await saveThreatReport({
        scanType,
        targetInput,
        analysis,
        blocked: shouldBlock || result.blockedByRule,
        status: reportStatus,
        overrideUser: currentUser,
      });

      if (shouldBlock && analysis.suggestedBlockRule?.pattern) {
        const alreadyExists = rules.some(
          (r) =>
            r.pattern.toLowerCase() ===
            analysis.suggestedBlockRule.pattern.trim().toLowerCase()
        );
        if (!alreadyExists) {
          await createBlockRule({
            ruleType: analysis.suggestedBlockRule.ruleType,
            pattern: analysis.suggestedBlockRule.pattern,
            reason: analysis.suggestedBlockRule.reason,
            severity: analysis.suggestedBlockRule.severity,
            overrideUser: currentUser,
          });
        }
      }

      setActionSuccess(
        shouldBlock
          ? "Threat blocked in active firewall rules and logged to Threat Reports."
          : "Forensic inspection saved to Threat Reports."
      );
      if (onReportSaved) onReportSaved();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Could not save threat record.");
    } finally {
      setActionBusy(false);
    }
  };

  const currentMode = SCAN_MODES.find((m) => m.id === scanType) || SCAN_MODES[0];

  const getVerdictDisplay = (verdict: string) => {
    if (verdict === "malicious") {
      return {
        label: "Malicious Threat Detected",
        textClass: "text-red-400",
        borderClass: "border-red-900/70 bg-red-950/20",
        Icon: ShieldAlert,
      };
    }
    if (verdict === "suspicious") {
      return {
        label: "Suspicious Activity Flagged",
        textClass: "text-amber-400",
        borderClass: "border-amber-900/70 bg-amber-950/20",
        Icon: AlertTriangle,
      };
    }
    return {
      label: "No Active Threat Detected",
      textClass: "text-emerald-400",
      borderClass: "border-emerald-900/70 bg-emerald-950/20",
      Icon: ShieldCheck,
    };
  };

  return (
    <section className="space-y-6" aria-label="AI Threat Scanner">
      <div className="bg-[#111822] border border-slate-800 rounded-xl p-6 space-y-5">
        <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
          <div>
            <h2 className="text-xl font-semibold text-slate-100">
              Real-Time AI Threat & Phishing Detector
            </h2>
            <p className="text-sm text-slate-400 mt-1">
              Inspect URLs, Nigerian banking/BVN SMS alerts, emails, or payloads against active blocklists and Gemini threat intelligence.
            </p>
          </div>

          <div
            className="inline-flex items-center gap-1 p-1 bg-[#0B0F14] border border-slate-800 rounded-lg self-start"
            role="tablist"
            aria-label="Scan mode"
          >
            {SCAN_MODES.map((mode) => {
              const Icon = mode.icon;
              const active = scanType === mode.id;
              return (
                <button
                  key={mode.id}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  onClick={() => setScanType(mode.id)}
                  className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                    active
                      ? "bg-[#1A2432] text-emerald-400"
                      : "text-slate-400 hover:text-slate-200"
                  }`}
                >
                  <Icon className="w-3.5 h-3.5" />
                  {mode.label}
                </button>
              );
            })}
          </div>
        </div>

        <form onSubmit={runAnalysis} className="space-y-4">
          <div>
            <textarea
              rows={4}
              maxLength={BLUEPRINT_LIMITS.MAX_TARGET_INPUT}
              value={targetInput}
              onChange={(e) => setTargetInput(e.target.value)}
              placeholder={currentMode.placeholder}
              className="w-full px-4 py-3 text-sm font-mono bg-[#0B0F14] border border-slate-700/80 rounded-lg text-slate-100 placeholder:text-slate-500 focus:outline-none focus:ring-2 focus:ring-emerald-500 resize-y"
            />
            <div className="flex flex-wrap items-center justify-between gap-3 mt-2.5">
              <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
                <span>Test samples:</span>
                {NIGERIAN_THREAT_SAMPLES.map((sample, idx) => (
                  <React.Fragment key={sample.id}>
                    {idx > 0 && <span aria-hidden="true">·</span>}
                    <button
                      type="button"
                      onClick={() => {
                        setScanType(sample.scanType);
                        setTargetInput(sample.content);
                        setResult(null);
                        setErrorMsg(null);
                        setActionSuccess(null);
                      }}
                      className="text-emerald-400 hover:text-emerald-300 underline-offset-4 hover:underline whitespace-nowrap shrink-0"
                    >
                      {sample.label}
                    </button>
                  </React.Fragment>
                ))}
              </div>
              <span className="text-xs font-mono tabular-nums text-slate-500">
                {targetInput.length} / {BLUEPRINT_LIMITS.MAX_TARGET_INPUT}
              </span>
            </div>
          </div>

          {errorMsg && (
            <div className="p-3.5 rounded-lg border border-red-900/70 bg-red-950/30 text-sm text-red-300 flex items-center gap-2.5">
              <ShieldAlert className="w-4 h-4 shrink-0 text-red-400" />
              <span>{errorMsg}</span>
            </div>
          )}

          <div className="flex flex-wrap items-center justify-between gap-4 pt-1">
            <span className="text-xs text-slate-400">
              Active firewall rules evaluated:{" "}
              <strong className="font-mono tabular-nums text-slate-200">
                {activeRules.length}
              </strong>
            </span>
            <div className="flex items-center gap-3">
              {targetInput && (
                <button
                  type="button"
                  onClick={() => {
                    setTargetInput("");
                    setResult(null);
                    setErrorMsg(null);
                    setActionSuccess(null);
                  }}
                  className="px-4 py-2 text-sm font-medium text-slate-300 hover:text-slate-100 border border-slate-700 rounded-lg transition-colors whitespace-nowrap shrink-0"
                >
                  Clear
                </button>
              )}
              <button
                type="submit"
                disabled={analyzing}
                className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-semibold text-slate-950 bg-emerald-500 hover:bg-emerald-400 disabled:opacity-60 rounded-lg transition-colors whitespace-nowrap shrink-0"
              >
                {analyzing ? (
                  <>
                    <Loader2 className="w-4 h-4 animate-spin" />
                    Inspecting Target...
                  </>
                ) : (
                  <>
                    <Search className="w-4 h-4" />
                    Analyze Threat
                  </>
                )}
              </button>
            </div>
          </div>
        </form>
      </div>

      {result && (
        <div
          className={`border rounded-xl p-6 space-y-6 ${
            getVerdictDisplay(result.analysis.verdict).borderClass
          }`}
        >
          {(() => {
            const v = getVerdictDisplay(result.analysis.verdict);
            const VerdictIcon = v.Icon;
            return (
              <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4 pb-5 border-b border-slate-800/80">
                <div className="space-y-1">
                  <div className={`inline-flex items-center gap-2 text-base font-semibold ${v.textClass}`}>
                    <VerdictIcon className="w-5 h-5 shrink-0" />
                    <span>{v.label}</span>
                  </div>
                  <div className="flex flex-wrap items-center gap-2 text-xs text-slate-300">
                    <span>{result.analysis.threatCategory}</span>
                    <span aria-hidden="true">·</span>
                    <span>Escalation: {result.analysis.regulatoryAgency}</span>
                    {result.blockedByRule && (
                      <>
                        <span aria-hidden="true">·</span>
                        <span className="text-red-300 font-medium">
                          Matched Active Blocklist Rule
                        </span>
                      </>
                    )}
                  </div>
                </div>

                <div className="flex items-center gap-6 shrink-0">
                  <div>
                    <p className="text-xs text-slate-400">Risk Score</p>
                    <p className={`text-2xl font-bold font-mono tabular-nums ${v.textClass}`}>
                      {result.analysis.riskScore}/100
                    </p>
                  </div>
                  <div>
                    <p className="text-xs text-slate-400">Confidence</p>
                    <p className="text-2xl font-bold font-mono tabular-nums text-slate-100">
                      {result.analysis.confidence}%
                    </p>
                  </div>
                </div>
              </div>
            );
          })()}

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="space-y-2">
              <h3 className="text-sm font-semibold text-slate-100">Forensic Summary</h3>
              <p className="text-sm text-slate-300 leading-relaxed">{result.analysis.summary}</p>
            </div>
            <div className="space-y-2">
              <h3 className="text-sm font-semibold text-slate-100">Nigerian Threat Intelligence</h3>
              <p className="text-sm text-slate-300 leading-relaxed">
                {result.analysis.nigerianContext}
              </p>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 pt-4 border-t border-slate-800/80">
            <div className="space-y-2">
              <h3 className="text-sm font-semibold text-slate-100">
                Indicators of Compromise (IOCs)
              </h3>
              {result.analysis.iocs.length > 0 ? (
                <ul className="space-y-1.5 text-xs font-mono text-slate-300">
                  {result.analysis.iocs.map((ioc, idx) => (
                    <li key={`${ioc}-${idx}`} className="break-all py-1 border-b border-slate-800/60 last:border-0">
                      {ioc}
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="text-xs text-slate-400">No malicious IOCs extracted.</p>
              )}
            </div>

            <div className="space-y-2">
              <h3 className="text-sm font-semibold text-slate-100">Recommended Mitigation</h3>
              <p className="text-sm text-slate-300 leading-relaxed">
                {result.analysis.recommendedAction}
              </p>
              {result.analysis.suggestedBlockRule?.pattern && (
                <p className="text-xs font-mono text-slate-400 pt-1">
                  Suggested Rule ({result.analysis.suggestedBlockRule.ruleType}):{" "}
                  <span className="text-slate-200">{result.analysis.suggestedBlockRule.pattern}</span>
                </p>
              )}
            </div>
          </div>

          {actionSuccess && (
            <div className="p-3.5 rounded-lg border border-emerald-800/70 bg-emerald-950/30 text-sm text-emerald-300 flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4 shrink-0" />
              <span>{actionSuccess}</span>
            </div>
          )}

          <div className="flex flex-wrap items-center justify-end gap-3 pt-2 border-t border-slate-800/80">
            <button
              type="button"
              disabled={actionBusy}
              onClick={() => handleSaveAndBlock(false)}
              className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-slate-100 bg-[#141C26] hover:bg-[#1A2432] border border-slate-700 rounded-lg transition-colors whitespace-nowrap shrink-0"
            >
              <FilePlus2 className="w-4 h-4" />
              {user ? "Save Threat Report" : "Sign In & Save Report"}
            </button>

            {result.analysis.verdict !== "safe" && (
              <button
                type="button"
                disabled={actionBusy}
                onClick={() => handleSaveAndBlock(true)}
                className="inline-flex items-center gap-2 px-4 py-2 text-sm font-semibold text-white bg-red-600 hover:bg-red-500 disabled:opacity-60 rounded-lg transition-colors whitespace-nowrap shrink-0"
              >
                <Ban className="w-4 h-4" />
                {user ? "Block Threat & Save Report" : "Sign In to Block & Save"}
              </button>
            )}
          </div>
        </div>
      )}
    </section>
  );
}
