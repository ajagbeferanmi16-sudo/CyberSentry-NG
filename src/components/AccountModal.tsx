import React, { useState, useEffect } from "react";
import { X, LogOut, Check, Shield } from "lucide-react";
import { useAuth } from "../context/AuthContext";
import { BLUEPRINT_LIMITS } from "../types/security";

interface AccountModalProps {
  open: boolean;
  onClose: () => void;
}

export function AccountModal({ open, onClose }: AccountModalProps) {
  const { user, profile, reports, rules, updateOrganization, signOut } = useAuth();
  const [orgInput, setOrgInput] = useState(profile?.organization || "");
  const [saving, setSaving] = useState(false);
  const [savedMsg, setSavedMsg] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  useEffect(() => {
    setOrgInput(profile?.organization || "");
  }, [profile?.organization, open]);

  if (!open || !user) return null;

  const handleSaveOrg = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setErrorMsg(null);
    setSavedMsg(false);
    try {
      await updateOrganization(orgInput);
      setSavedMsg(true);
      setTimeout(() => setSavedMsg(false), 2500);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Could not update organization.");
    } finally {
      setSaving(false);
    }
  };

  const handleSignOut = async () => {
    await signOut();
    onClose();
  };

  return (
    <div
      className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="account-modal-title"
    >
      <div className="w-full max-w-md bg-[#111822] border border-slate-800 rounded-xl p-6 space-y-6">
        <div className="flex items-start justify-between gap-4">
          <div className="flex items-center gap-3">
            <img
              src={
                profile?.photoURL ||
                user.photoURL ||
                "/src/assets/images/avatar_analyst_default_1796382758266.jpg"
              }
              alt={profile?.displayName || "Analyst"}
              referrerPolicy="no-referrer"
              className="w-12 h-12 rounded-full object-cover border border-slate-700 bg-slate-800"
            />
            <div className="min-w-0">
              <h2 id="account-modal-title" className="text-base font-semibold text-slate-100 truncate">
                {profile?.displayName || user.displayName || "Security Analyst"}
              </h2>
              <p className="text-xs text-slate-400 truncate">{user.email}</p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close account modal"
            className="p-2 text-slate-400 hover:text-slate-100 rounded-lg hover:bg-slate-800 transition-colors"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="grid grid-cols-2 gap-4 py-4 border-y border-slate-800">
          <div>
            <p className="text-xs text-slate-400">Saved Reports</p>
            <p className="text-xl font-semibold font-mono tabular-nums text-slate-100 mt-1">
              {reports.length}
            </p>
          </div>
          <div>
            <p className="text-xs text-slate-400">Active Rules</p>
            <p className="text-xl font-semibold font-mono tabular-nums text-emerald-400 mt-1">
              {rules.filter((r) => r.active).length}
            </p>
          </div>
        </div>

        <form onSubmit={handleSaveOrg} className="space-y-3">
          <label className="block text-xs font-medium text-slate-300" htmlFor="org-input">
            Organization or Security Team
          </label>
          <input
            id="org-input"
            type="text"
            maxLength={BLUEPRINT_LIMITS.MAX_ORG_LEN}
            value={orgInput}
            onChange={(e) => setOrgInput(e.target.value)}
            placeholder="e.g., Lagos FinTech SOC"
            className="w-full px-3.5 py-2.5 text-sm bg-[#0B0F14] border border-slate-700 rounded-lg text-slate-100 placeholder:text-slate-500 focus:outline-none focus:ring-2 focus:ring-emerald-500"
          />
          {errorMsg && <p className="text-xs text-red-400">{errorMsg}</p>}
          <div className="flex items-center justify-between pt-1">
            <span className="inline-flex items-center gap-1.5 text-xs text-slate-400">
              <Shield className="w-3.5 h-3.5 text-emerald-400" />
              Verified Analyst Session
            </span>
            <button
              type="submit"
              disabled={saving}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium bg-emerald-600 hover:bg-emerald-500 disabled:opacity-60 text-white rounded-lg transition-colors"
            >
              {savedMsg ? (
                <>
                  <Check className="w-3.5 h-3.5" />
                  Saved
                </>
              ) : saving ? (
                "Saving..."
              ) : (
                "Save Profile"
              )}
            </button>
          </div>
        </form>

        <div className="pt-4 border-t border-slate-800 flex justify-end">
          <button
            type="button"
            onClick={handleSignOut}
            className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-red-300 hover:text-red-200 hover:bg-red-950/40 border border-red-900/50 rounded-lg transition-colors"
          >
            <LogOut className="w-4 h-4" />
            Sign Out
          </button>
        </div>
      </div>
    </div>
  );
}
