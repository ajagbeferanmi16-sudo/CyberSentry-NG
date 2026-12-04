import React, { useState, useMemo } from "react";
import {
  FileText,
  Search,
  ShieldAlert,
  AlertTriangle,
  ShieldCheck,
  Download,
  Trash2,
  X,
  Loader2,
  Lock,
} from "lucide-react";
import { useAuth } from "../context/AuthContext";
import {
  ExecutiveBriefing,
  ReportStatus,
  ThreatReport,
  ThreatVerdict,
} from "../types/security";

interface ThreatReportsViewProps {
  onGoToScanner: () => void;
}

function formatTimestamp(val: unknown): string {
  if (!val) return "Just now";
  let date: Date | null = null;
  if (typeof val === "object" && val !== null && "toDate" in val) {
    date = (val as { toDate: () => Date }).toDate();
  } else if (typeof val === "object" && val !== null && "seconds" in val) {
    date = new Date(((val as { seconds: number }).seconds ?? 0) * 1000);
  }
  if (!date || Number.isNaN(date.getTime())) return "Just now";
  return date.toLocaleString("en-NG", {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function ThreatReportsView({ onGoToScanner }: ThreatReportsViewProps) {
  const {
    user,
    reports,
    dataLoading,
    signInWithGoogle,
    updateReportStatus,
    deleteThreatReport,
  } = useAuth();

  const [verdictFilter, setVerdictFilter] = useState<"all" | ThreatVerdict>("all");
  const [searchTerm, setSearchTerm] = useState("");
  const [selectedReportId, setSelectedReportId] = useState<string | null>(null);
  const [briefing, setBriefing] = useState<ExecutiveBriefing | null>(null);
  const [briefingLoading, setBriefingLoading] = useState(false);
  const [briefingError, setBriefingError] = useState<string | null>(null);

  const filteredReports = useMemo(() => {
    const q = searchTerm.trim().toLowerCase();
    return reports.filter((rep) => {
      if (verdictFilter !== "all" && rep.verdict !== verdictFilter) return false;
      if (q) {
        return (
          rep.threatCategory.toLowerCase().includes(q) ||
          rep.targetInput.toLowerCase().includes(q) ||
          rep.summary.toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [reports, verdictFilter, searchTerm]);

  const selectedReport: ThreatReport | null = useMemo(
    () => reports.find((r) => r.reportId === selectedReportId) || null,
    [reports, selectedReportId]
  );

  const handleSelectReport = (rep: ThreatReport) => {
    setSelectedReportId(rep.reportId);
    setBriefing(null);
    setBriefingError(null);
  };

  const handleExportJson = (rep: ThreatReport) => {
    const blob = new Blob([JSON.stringify(rep, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `cybersentry-${rep.reportId}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleGenerateBriefing = async (rep: ThreatReport) => {
    setBriefingLoading(true);
    setBriefingError(null);
    try {
      const response = await fetch("/api/threat-briefing", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          threatCategory: rep.threatCategory,
          targetInput: rep.targetInput,
          summary: rep.summary,
          nigerianContext: rep.nigerianContext,
          regulatoryAgency: rep.regulatoryAgency,
        }),
      });
      const data = await response.json();
      if (!response.ok) {
        throw new Error(data.error || "Could not generate advisory briefing.");
      }
      setBriefing(data.briefing as ExecutiveBriefing);
    } catch (err) {
      setBriefingError(err instanceof Error ? err.message : "Briefing request failed.");
    } finally {
      setBriefingLoading(false);
    }
  };

  const renderVerdict = (verdict: ThreatVerdict) => {
    if (verdict === "malicious") {
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-red-400">
          <ShieldAlert className="w-3.5 h-3.5 shrink-0" />
          Malicious
        </span>
      );
    }
    if (verdict === "suspicious") {
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-amber-400">
          <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
          Suspicious
        </span>
      );
    }
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-400">
        <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
        Safe
      </span>
    );
  };

  if (!user) {
    return (
      <section className="bg-[#111822] border border-slate-800 rounded-xl p-10 text-center space-y-4">
        <FileText className="w-10 h-10 text-emerald-400 mx-auto" />
        <div className="space-y-1.5 max-w-md mx-auto">
          <h2 className="text-lg font-semibold text-slate-100">
            Sign in to access persisted Threat Reports
          </h2>
          <p className="text-sm text-slate-400">
            Review forensic AI incident records, manage resolution statuses, and export Nigerian regulatory compliance briefings.
          </p>
        </div>
        <button
          type="button"
          onClick={() => signInWithGoogle()}
          className="px-5 py-2.5 text-sm font-semibold text-slate-950 bg-emerald-500 hover:bg-emerald-400 rounded-lg transition-colors"
        >
          Sign In with Google
        </button>
      </section>
    );
  }

  return (
    <section className="space-y-6" aria-label="Threat Reports">
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <div
          className={`${
            selectedReport ? "lg:col-span-7" : "lg:col-span-12"
          } bg-[#111822] border border-slate-800 rounded-xl overflow-hidden`}
        >
          <div className="p-4 border-b border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="inline-flex items-center gap-1 p-1 bg-[#0B0F14] border border-slate-800 rounded-lg self-start">
              {(["all", "malicious", "suspicious", "safe"] as const).map((tab) => (
                <button
                  key={tab}
                  type="button"
                  onClick={() => setVerdictFilter(tab)}
                  className={`px-3 py-1 text-xs font-medium rounded-md capitalize transition-colors ${
                    verdictFilter === tab
                      ? "bg-[#1A2432] text-emerald-400"
                      : "text-slate-400 hover:text-slate-200"
                  }`}
                >
                  {tab}
                </button>
              ))}
            </div>

            <div className="relative flex-1 sm:max-w-xs">
              <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
                placeholder="Search category, URL, summary..."
                className="w-full pl-8 pr-3 py-1.5 text-xs bg-[#0B0F14] border border-slate-700 rounded-lg text-slate-100 placeholder:text-slate-500 focus:outline-none focus:ring-2 focus:ring-emerald-500"
              />
            </div>
          </div>

          {dataLoading ? (
            <div className="p-4 space-y-2.5">
              {[1, 2, 3, 4].map((n) => (
                <div key={n} className="h-10 bg-slate-800/50 rounded animate-pulse" />
              ))}
            </div>
          ) : filteredReports.length === 0 ? (
            <div className="p-10 text-center space-y-3">
              <FileText className="w-8 h-8 text-slate-600 mx-auto" />
              <div className="space-y-1">
                <p className="text-sm font-medium text-slate-200">
                  No threat reports recorded yet
                </p>
                <p className="text-xs text-slate-400 max-w-sm mx-auto">
                  Analyze a suspicious URL, banking SMS, or phishing email in the Threat Scanner and save it to build your forensic incident log.
                </p>
              </div>
              <button
                type="button"
                onClick={onGoToScanner}
                className="px-4 py-2 text-xs font-semibold text-slate-950 bg-emerald-500 hover:bg-emerald-400 rounded-lg transition-colors"
              >
                Open Threat Scanner
              </button>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-800 text-xs font-medium text-slate-400">
                    <th className="py-2.5 px-4">Threat & Target</th>
                    <th className="py-2.5 px-3">Verdict</th>
                    <th className="py-2.5 px-3 text-right">Risk</th>
                    <th className="py-2.5 px-3">Status</th>
                    <th className="py-2.5 px-4 text-right">Logged</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70 text-sm">
                  {filteredReports.map((rep) => {
                    const isSelected = rep.reportId === selectedReportId;
                    return (
                      <tr
                        key={rep.reportId}
                        onClick={() => handleSelectReport(rep)}
                        className={`cursor-pointer transition-colors ${
                          isSelected ? "bg-emerald-950/25" : "hover:bg-slate-800/35"
                        }`}
                      >
                        <td className="py-2.5 px-4 max-w-[260px]">
                          <p className="text-xs font-semibold text-slate-100 truncate">
                            {rep.threatCategory}
                          </p>
                          <p className="text-xs font-mono text-slate-400 truncate mt-0.5">
                            {rep.scanType.toUpperCase()} · {rep.targetInput}
                          </p>
                        </td>
                        <td className="py-2.5 px-3 whitespace-nowrap">
                          {renderVerdict(rep.verdict)}
                        </td>
                        <td className="py-2.5 px-3 text-right font-mono text-xs tabular-nums text-slate-200">
                          {rep.riskScore}
                        </td>
                        <td className="py-2.5 px-3 whitespace-nowrap text-xs text-slate-300 capitalize">
                          {rep.status.replace("_", " ")}
                        </td>
                        <td className="py-2.5 px-4 text-right font-mono text-xs tabular-nums text-slate-400 whitespace-nowrap">
                          {formatTimestamp(rep.createdAt)}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* Forensic Report Detail Panel */}
        {selectedReport && (
          <aside className="lg:col-span-5 bg-[#111822] border border-slate-800 rounded-xl p-6 space-y-5">
            <div className="flex items-start justify-between gap-3 pb-4 border-b border-slate-800">
              <div className="min-w-0 space-y-1">
                {renderVerdict(selectedReport.verdict)}
                <h3 className="text-base font-semibold text-slate-100">
                  {selectedReport.threatCategory}
                </h3>
                <p className="text-xs font-mono text-slate-400 tabular-nums">
                  {selectedReport.reportId} · Risk {selectedReport.riskScore}/100 · Confidence{" "}
                  {selectedReport.confidence}%
                </p>
              </div>
              <button
                type="button"
                onClick={() => setSelectedReportId(null)}
                aria-label="Close report detail"
                className="p-1.5 text-slate-400 hover:text-slate-100 rounded-lg hover:bg-slate-800"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="space-y-3">
              <div>
                <p className="text-xs font-medium text-slate-400">Submitted Artifact</p>
                <p className="mt-1 p-3 bg-[#0B0F14] border border-slate-800 rounded-lg text-xs font-mono text-slate-200 break-all max-h-28 overflow-y-auto">
                  {selectedReport.targetInput}
                </p>
              </div>

              <div>
                <p className="text-xs font-medium text-slate-400">Forensic Summary</p>
                <p className="mt-1 text-sm text-slate-300 leading-relaxed">
                  {selectedReport.summary}
                </p>
              </div>

              {selectedReport.nigerianContext && (
                <div>
                  <p className="text-xs font-medium text-slate-400">
                    Nigerian Context & Regulatory Path
                  </p>
                  <p className="mt-1 text-xs text-slate-300 leading-relaxed">
                    {selectedReport.nigerianContext}
                  </p>
                </div>
              )}

              <div>
                <p className="text-xs font-medium text-slate-400">Incident Status</p>
                {selectedReport.status === "resolved" ? (
                  <div className="mt-1.5 inline-flex items-center gap-1.5 text-xs text-emerald-400">
                    <Lock className="w-3.5 h-3.5" />
                    Resolved (Locked)
                  </div>
                ) : (
                  <div className="mt-1.5 flex flex-wrap gap-1.5">
                    {(
                      [
                        { id: "blocked", label: "Blocked", blocked: true },
                        { id: "investigating", label: "Investigating", blocked: selectedReport.blocked },
                        { id: "resolved", label: "Resolved", blocked: true },
                        { id: "false_positive", label: "False Positive", blocked: false },
                      ] as Array<{ id: ReportStatus; label: string; blocked: boolean }>
                    ).map((st) => (
                      <button
                        key={st.id}
                        type="button"
                        onClick={() =>
                          updateReportStatus(selectedReport.reportId, st.id, st.blocked)
                        }
                        className={`px-2.5 py-1 text-xs font-medium rounded-md border transition-colors ${
                          selectedReport.status === st.id
                            ? "bg-emerald-950/60 border-emerald-600 text-emerald-300"
                            : "bg-[#0B0F14] border-slate-700 text-slate-300 hover:border-slate-500"
                        }`}
                      >
                        {st.label}
                      </button>
                    ))}
                  </div>
                )}
              </div>
            </div>

            {/* AI Advisory Brief */}
            <div className="pt-4 border-t border-slate-800 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <button
                  type="button"
                  disabled={briefingLoading}
                  onClick={() => handleGenerateBriefing(selectedReport)}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-slate-950 bg-emerald-500 hover:bg-emerald-400 disabled:opacity-60 rounded-lg transition-colors"
                >
                  {briefingLoading ? (
                    <>
                      <Loader2 className="w-3.5 h-3.5 animate-spin" />
                      Generating Brief...
                    </>
                  ) : (
                    <>
                      <ShieldCheck className="w-3.5 h-3.5" />
                      AI Containment Brief
                    </>
                  )}
                </button>

                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => handleExportJson(selectedReport)}
                    className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-200 bg-[#1A2432] hover:bg-[#233042] border border-slate-700 rounded-lg transition-colors"
                  >
                    <Download className="w-3.5 h-3.5" />
                    Export
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      deleteThreatReport(selectedReport.reportId);
                      setSelectedReportId(null);
                    }}
                    aria-label="Delete report"
                    className="p-2 text-slate-400 hover:text-red-400 border border-slate-700 rounded-lg hover:bg-slate-800 transition-colors"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>

              {briefingError && <p className="text-xs text-red-400">{briefingError}</p>}

              {briefing && (
                <div className="p-4 bg-[#0B0F14] border border-slate-800 rounded-lg space-y-3 text-xs">
                  <h4 className="font-semibold text-emerald-400">{briefing.headline}</h4>
                  <p className="text-slate-300 leading-relaxed">{briefing.executiveSummary}</p>
                  <div>
                    <p className="font-medium text-slate-200 mb-1">Containment Steps</p>
                    <ul className="list-disc pl-4 space-y-1 text-slate-300">
                      {briefing.containmentSteps.map((step, i) => (
                        <li key={i}>{step}</li>
                      ))}
                    </ul>
                  </div>
                  <p className="text-slate-400">
                    <strong className="text-slate-200">NDPA Compliance:</strong>{" "}
                    {briefing.ndpaComplianceNote}
                  </p>
                  <p className="text-slate-400">
                    <strong className="text-slate-200">Escalation:</strong>{" "}
                    {briefing.escalationGuidance}
                  </p>
                </div>
              )}
            </div>
          </aside>
        )}
      </div>
    </section>
  );
}
