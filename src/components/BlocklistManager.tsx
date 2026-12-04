import React, { useState, useMemo } from "react";
import {
  ShieldBan,
  Plus,
  Trash2,
  Power,
  Search,
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
} from "lucide-react";
import { useAuth } from "../context/AuthContext";
import { BLUEPRINT_LIMITS, RuleSeverity, RuleType } from "../types/security";

export function BlocklistManager() {
  const {
    user,
    rules,
    dataLoading,
    signInWithGoogle,
    createBlockRule,
    toggleBlockRule,
    recordRuleHit,
    deleteBlockRule,
  } = useAuth();

  const [ruleType, setRuleType] = useState<RuleType>("domain");
  const [pattern, setPattern] = useState("");
  const [reason, setReason] = useState("");
  const [severity, setSeverity] = useState<RuleSeverity>("high");
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const [filterState, setFilterState] = useState<"all" | "active" | "paused">("all");
  const [searchTerm, setSearchTerm] = useState("");
  const [testInput, setTestInput] = useState("");
  const [testOutcome, setTestOutcome] = useState<{
    matched: boolean;
    message: string;
  } | null>(null);

  const filteredRules = useMemo(() => {
    const q = searchTerm.trim().toLowerCase();
    return rules.filter((r) => {
      if (filterState === "active" && !r.active) return false;
      if (filterState === "paused" && r.active) return false;
      if (q) {
        return (
          r.pattern.toLowerCase().includes(q) ||
          r.reason.toLowerCase().includes(q) ||
          r.ruleType.toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [rules, filterState, searchTerm]);

  const handleAddRule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!pattern.trim()) {
      setErrorMsg("Enter a domain, URL, sender ID, IP, or keyword pattern.");
      return;
    }

    setSubmitting(true);
    setErrorMsg(null);
    try {
      let currentUser = user;
      if (!currentUser) {
        currentUser = await signInWithGoogle();
        if (!currentUser) {
          setSubmitting(false);
          return;
        }
      }

      await createBlockRule({
        ruleType,
        pattern,
        reason: reason || "Manual block rule added in CyberSentry NG",
        severity,
        overrideUser: currentUser,
      });

      setPattern("");
      setReason("");
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to save rule.");
    } finally {
      setSubmitting(false);
    }
  };

  const handleTestShield = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = testInput.trim().toLowerCase();
    if (!trimmed) return;

    const matched = rules.filter(
      (r) => r.active && trimmed.includes(r.pattern.toLowerCase())
    );

    if (matched.length > 0) {
      setTestOutcome({
        matched: true,
        message: `Blocked by ${matched.length} active rule(s): ${matched
          .map((m) => m.pattern)
          .join(", ")}`,
      });
      for (const m of matched) {
        await recordRuleHit(m.ruleId).catch(() => {});
      }
    } else {
      setTestOutcome({
        matched: false,
        message: "No active blocklist rules matched this input.",
      });
    }
  };

  const renderSeverity = (sev: RuleSeverity) => {
    if (sev === "critical") {
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-red-400">
          <ShieldAlert className="w-3.5 h-3.5" />
          Critical
        </span>
      );
    }
    if (sev === "high") {
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-amber-400">
          <AlertTriangle className="w-3.5 h-3.5" />
          High
        </span>
      );
    }
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-300">
        <ShieldCheck className="w-3.5 h-3.5" />
        Medium
      </span>
    );
  };

  return (
    <section className="space-y-6" aria-label="Real-Time Blocklist Rules">
      {!user && (
        <div className="bg-[#111822] border border-slate-800 rounded-xl p-6 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
          <div>
            <h2 className="text-lg font-semibold text-slate-100">
              Sign in to manage persistent firewall blocklist rules
            </h2>
            <p className="text-sm text-slate-400 mt-1">
              Your custom phishing domains, sender IDs, and IP rules sync in real time and automatically block matching scans.
            </p>
          </div>
          <button
            type="button"
            onClick={() => signInWithGoogle()}
            className="px-4 py-2.5 text-sm font-semibold text-slate-950 bg-emerald-500 hover:bg-emerald-400 rounded-lg transition-colors whitespace-nowrap shrink-0"
          >
            Sign In with Google
          </button>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Create Rule Form */}
        <form
          onSubmit={handleAddRule}
          className="lg:col-span-5 bg-[#111822] border border-slate-800 rounded-xl p-6 space-y-4"
        >
          <div>
            <h2 className="text-base font-semibold text-slate-100">Add Blocklist Rule</h2>
            <p className="text-xs text-slate-400 mt-1">
              Block malicious Nigerian phishing domains, SMS sender IDs, or keywords immediately.
            </p>
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div className="space-y-1.5">
              <label htmlFor="rule-type" className="block text-xs font-medium text-slate-300">
                Rule Type
              </label>
              <select
                id="rule-type"
                value={ruleType}
                onChange={(e) => setRuleType(e.target.value as RuleType)}
                className="w-full px-3 py-2 text-sm bg-[#0B0F14] border border-slate-700 rounded-lg text-slate-100 focus:outline-none focus:ring-2 focus:ring-emerald-500"
              >
                <option value="domain">Domain</option>
                <option value="url">URL</option>
                <option value="sender_id">Sender ID / Email</option>
                <option value="ip_address">IP Address</option>
                <option value="keyword">SMS / Payload Keyword</option>
              </select>
            </div>

            <div className="space-y-1.5">
              <label htmlFor="rule-severity" className="block text-xs font-medium text-slate-300">
                Severity
              </label>
              <select
                id="rule-severity"
                value={severity}
                onChange={(e) => setSeverity(e.target.value as RuleSeverity)}
                className="w-full px-3 py-2 text-sm bg-[#0B0F14] border border-slate-700 rounded-lg text-slate-100 focus:outline-none focus:ring-2 focus:ring-emerald-500"
              >
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
              </select>
            </div>
          </div>

          <div className="space-y-1.5">
            <label htmlFor="rule-pattern" className="block text-xs font-medium text-slate-300">
              Match Pattern
            </label>
            <input
              id="rule-pattern"
              type="text"
              maxLength={BLUEPRINT_LIMITS.MAX_PATTERN_LEN}
              value={pattern}
              onChange={(e) => setPattern(e.target.value)}
              placeholder="e.g., nibss-bvn-verify-portal.com.ng"
              className="w-full px-3.5 py-2 text-sm font-mono bg-[#0B0F14] border border-slate-700 rounded-lg text-slate-100 placeholder:text-slate-500 focus:outline-none focus:ring-2 focus:ring-emerald-500"
            />
          </div>

          <div className="space-y-1.5">
            <label htmlFor="rule-reason" className="block text-xs font-medium text-slate-300">
              Blocking Reason
            </label>
            <input
              id="rule-reason"
              type="text"
              maxLength={BLUEPRINT_LIMITS.MAX_REASON_LEN}
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              placeholder="e.g., BVN credential harvesting campaign"
              className="w-full px-3.5 py-2 text-sm bg-[#0B0F14] border border-slate-700 rounded-lg text-slate-100 placeholder:text-slate-500 focus:outline-none focus:ring-2 focus:ring-emerald-500"
            />
          </div>

          {errorMsg && <p className="text-xs text-red-400">{errorMsg}</p>}

          <button
            type="submit"
            disabled={submitting}
            className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-semibold text-slate-950 bg-emerald-500 hover:bg-emerald-400 disabled:opacity-60 rounded-lg transition-colors"
          >
            <Plus className="w-4 h-4" />
            {submitting ? "Adding Rule..." : "Activate Block Rule"}
          </button>
        </form>

        {/* Active Rules Table + Live Test */}
        <div className="lg:col-span-7 space-y-6">
          {user && (
            <form
              onSubmit={handleTestShield}
              className="bg-[#111822] border border-slate-800 rounded-xl p-5 space-y-3"
            >
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-sm font-semibold text-slate-100">
                  Live Blocklist Enforcement Check
                </h3>
                <span className="text-xs text-slate-400">
                  Tests input against your active rules
                </span>
              </div>
              <div className="flex flex-col sm:flex-row gap-2.5">
                <input
                  type="text"
                  value={testInput}
                  onChange={(e) => setTestInput(e.target.value)}
                  placeholder="Test a domain, sender ID, or SMS snippet against active rules..."
                  className="flex-1 px-3.5 py-2 text-sm font-mono bg-[#0B0F14] border border-slate-700 rounded-lg text-slate-100 placeholder:text-slate-500 focus:outline-none focus:ring-2 focus:ring-emerald-500"
                />
                <button
                  type="submit"
                  className="px-4 py-2 text-sm font-medium text-slate-100 bg-[#1A2432] hover:bg-[#233042] border border-slate-700 rounded-lg transition-colors whitespace-nowrap shrink-0"
                >
                  Test Shield
                </button>
              </div>
              {testOutcome && (
                <div
                  className={`text-xs flex items-center gap-2 pt-1 ${
                    testOutcome.matched ? "text-red-400" : "text-emerald-400"
                  }`}
                >
                  {testOutcome.matched ? (
                    <ShieldBan className="w-4 h-4 shrink-0" />
                  ) : (
                    <ShieldCheck className="w-4 h-4 shrink-0" />
                  )}
                  <span>{testOutcome.message}</span>
                </div>
              )}
            </form>
          )}

          <div className="bg-[#111822] border border-slate-800 rounded-xl overflow-hidden">
            <div className="p-4 border-b border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div className="inline-flex items-center gap-1 p-1 bg-[#0B0F14] border border-slate-800 rounded-lg self-start">
                {(["all", "active", "paused"] as const).map((tab) => (
                  <button
                    key={tab}
                    type="button"
                    onClick={() => setFilterState(tab)}
                    className={`px-3 py-1 text-xs font-medium rounded-md capitalize transition-colors ${
                      filterState === tab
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
                  placeholder="Filter rules..."
                  className="w-full pl-8 pr-3 py-1.5 text-xs bg-[#0B0F14] border border-slate-700 rounded-lg text-slate-100 placeholder:text-slate-500 focus:outline-none focus:ring-2 focus:ring-emerald-500"
                />
              </div>
            </div>

            {dataLoading ? (
              <div className="p-4 space-y-2.5">
                {[1, 2, 3].map((n) => (
                  <div
                    key={n}
                    className="h-10 bg-slate-800/50 rounded animate-pulse"
                  />
                ))}
              </div>
            ) : filteredRules.length === 0 ? (
              <div className="p-10 text-center space-y-2">
                <ShieldBan className="w-8 h-8 text-slate-600 mx-auto" />
                <p className="text-sm font-medium text-slate-200">
                  No blocklist rules configured yet
                </p>
                <p className="text-xs text-slate-400 max-w-sm mx-auto">
                  Add a phishing domain, spoofed bank sender ID, or malicious keyword on the left, or block threats directly from the AI Scanner.
                </p>
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-slate-800 text-xs font-medium text-slate-400">
                      <th className="py-2.5 px-4">Pattern & Type</th>
                      <th className="py-2.5 px-3">Severity</th>
                      <th className="py-2.5 px-3 text-right">Hits</th>
                      <th className="py-2.5 px-3">State</th>
                      <th className="py-2.5 px-4 text-right">Actions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70 text-sm">
                    {filteredRules.map((rule) => (
                      <tr
                        key={rule.ruleId}
                        className="hover:bg-slate-800/30 transition-colors"
                      >
                        <td className="py-2.5 px-4 max-w-[260px]">
                          <p className="font-mono text-xs text-slate-100 truncate">
                            {rule.pattern}
                          </p>
                          <p className="text-xs text-slate-400 truncate mt-0.5">
                            {rule.ruleType.replace("_", " ")} · {rule.reason}
                          </p>
                        </td>
                        <td className="py-2.5 px-3 whitespace-nowrap">
                          {renderSeverity(rule.severity)}
                        </td>
                        <td className="py-2.5 px-3 text-right font-mono text-xs tabular-nums text-slate-300">
                          {rule.hitCount}
                        </td>
                        <td className="py-2.5 px-3 whitespace-nowrap">
                          <span
                            className={`text-xs font-medium ${
                              rule.active ? "text-emerald-400" : "text-slate-500"
                            }`}
                          >
                            {rule.active ? "Enforced" : "Paused"}
                          </span>
                        </td>
                        <td className="py-2.5 px-4 text-right whitespace-nowrap">
                          <div className="inline-flex items-center gap-1.5">
                            <button
                              type="button"
                              onClick={() => toggleBlockRule(rule.ruleId, !rule.active)}
                              title={rule.active ? "Pause rule" : "Enable rule"}
                              className="p-1.5 text-slate-400 hover:text-emerald-400 rounded hover:bg-slate-800 transition-colors"
                            >
                              <Power className="w-3.5 h-3.5" />
                            </button>
                            <button
                              type="button"
                              onClick={() => deleteBlockRule(rule.ruleId)}
                              title="Delete rule"
                              className="p-1.5 text-slate-400 hover:text-red-400 rounded hover:bg-slate-800 transition-colors"
                            >
                              <Trash2 className="w-3.5 h-3.5" />
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      </div>
    </section>
  );
}
