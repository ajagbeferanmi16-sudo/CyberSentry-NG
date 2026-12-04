import React from "react";
import { useAuth } from "../context/AuthContext";

export type AppSection = "overview" | "scanner" | "blocklist" | "reports";

interface HeaderProps {
  activeSection: AppSection;
  onNavigate: (section: AppSection) => void;
  onOpenAccount: () => void;
}

const NAV_ITEMS: Array<{ id: AppSection; label: string }> = [
  { id: "overview", label: "Overview" },
  { id: "scanner", label: "Threat Scanner" },
  { id: "blocklist", label: "Blocklist" },
  { id: "reports", label: "Threat Reports" },
];

export function Header({ activeSection, onNavigate, onOpenAccount }: HeaderProps) {
  const { user, profile, authBusy, signInWithGoogle } = useAuth();

  const displayLabel = profile?.displayName || user?.displayName || "Account";

  return (
    <header className="sticky top-0 z-40 bg-[#0B0F14]/95 backdrop-blur-md border-b border-slate-800/80">
      <div className="max-w-[1280px] mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-8">
        <button
          type="button"
          onClick={() => onNavigate("overview")}
          className="font-display text-lg font-bold tracking-tight text-slate-100 whitespace-nowrap shrink-0 hover:text-emerald-400 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500 rounded"
        >
          CyberSentry NG
        </button>

        <nav className="hidden md:flex items-center gap-6" aria-label="Primary">
          {NAV_ITEMS.map((item) => {
            const isActive = activeSection === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => onNavigate(item.id)}
                className={`py-1.5 text-sm font-medium whitespace-nowrap shrink-0 transition-colors border-b-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500 ${
                  isActive
                    ? "text-emerald-400 border-emerald-500"
                    : "text-slate-400 border-transparent hover:text-slate-100 hover:border-slate-700"
                }`}
              >
                {item.label}
              </button>
            );
          })}
        </nav>

        <div className="flex items-center shrink-0">
          {user ? (
            <button
              type="button"
              onClick={onOpenAccount}
              className="inline-flex items-center gap-2.5 px-3.5 py-2 text-sm font-medium text-slate-100 bg-[#141C26] hover:bg-[#1A2432] border border-slate-700/80 rounded-lg transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500"
            >
              <img
                src={
                  profile?.photoURL ||
                  user.photoURL ||
                  "/src/assets/images/avatar_analyst_default_1796382758266.jpg"
                }
                alt={displayLabel}
                referrerPolicy="no-referrer"
                className="w-5 h-5 rounded-full object-cover bg-slate-800 shrink-0"
              />
              <span className="max-w-[130px] truncate">{displayLabel}</span>
            </button>
          ) : (
            <button
              type="button"
              disabled={authBusy}
              onClick={() => signInWithGoogle()}
              className="px-4 py-2 text-sm font-medium text-slate-950 bg-emerald-500 hover:bg-emerald-400 disabled:opacity-60 rounded-lg transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
            >
              {authBusy ? "Signing In..." : "Sign In"}
            </button>
          )}
        </div>
      </div>

      {/* Compact mobile navigation row */}
      <div className="md:hidden border-t border-slate-800/70 px-4 py-2 flex items-center gap-4 overflow-x-auto">
        {NAV_ITEMS.map((item) => {
          const isActive = activeSection === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => onNavigate(item.id)}
              className={`text-xs font-medium whitespace-nowrap shrink-0 py-1 ${
                isActive ? "text-emerald-400" : "text-slate-400 hover:text-slate-200"
              }`}
            >
              {item.label}
            </button>
          );
        })}
      </div>
    </header>
  );
}
