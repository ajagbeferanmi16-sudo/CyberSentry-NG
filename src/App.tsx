import React, { useState } from "react";
import { AuthProvider, useAuth } from "./context/AuthContext";
import { ErrorBoundary } from "./components/ErrorBoundary";
import { Header, AppSection } from "./components/Header";
import { OverviewSection } from "./components/OverviewSection";
import { ThreatScannerPanel } from "./components/ThreatScannerPanel";
import { BlocklistManager } from "./components/BlocklistManager";
import { ThreatReportsView } from "./components/ThreatReportsView";
import { AccountModal } from "./components/AccountModal";
import { ScanType } from "./types/security";

function CyberSentryShell() {
  const { authError } = useAuth();
  const [activeSection, setActiveSection] = useState<AppSection>("overview");
  const [accountModalOpen, setAccountModalOpen] = useState(false);
  const [scannerPreset, setScannerPreset] = useState<{
    scanType: ScanType;
    content: string;
  } | null>(null);

  const handleLaunchScanner = (preset?: { scanType: ScanType; content: string }) => {
    if (preset) {
      setScannerPreset(preset);
    }
    setActiveSection("scanner");
  };

  return (
    <div className="min-h-screen bg-[#0B0F14] text-slate-100 flex flex-col">
      <Header
        activeSection={activeSection}
        onNavigate={(sec) => setActiveSection(sec)}
        onOpenAccount={() => setAccountModalOpen(true)}
      />

      <main className="flex-1 max-w-[1280px] w-full mx-auto px-4 sm:px-6 py-8 space-y-8">
        {authError && (
          <div className="p-4 rounded-xl border border-red-900/70 bg-red-950/30 text-sm text-red-300">
            Authentication notice: {authError}
          </div>
        )}

        {activeSection === "overview" && (
          <>
            <OverviewSection
              onLaunchScanner={handleLaunchScanner}
              onNavigateReports={() => setActiveSection("reports")}
            />
            <ThreatScannerPanel
              initialInput={scannerPreset?.content}
              initialScanType={scannerPreset?.scanType}
              onReportSaved={() => {}}
            />
          </>
        )}

        {activeSection === "scanner" && (
          <ThreatScannerPanel
            initialInput={scannerPreset?.content}
            initialScanType={scannerPreset?.scanType}
            onReportSaved={() => {}}
          />
        )}

        {activeSection === "blocklist" && <BlocklistManager />}

        {activeSection === "reports" && (
          <ThreatReportsView onGoToScanner={() => setActiveSection("scanner")} />
        )}
      </main>

      <footer className="border-t border-slate-800/80 py-6 mt-12">
        <div className="max-w-[1280px] mx-auto px-4 sm:px-6 flex flex-col sm:flex-row items-center justify-between gap-4 text-xs text-slate-500">
          <span>CyberSentry NG · Nigerian AI Threat Detection & Anti-Phishing Defense</span>
          <div className="flex items-center gap-4">
            <button
              type="button"
              onClick={() => setActiveSection("scanner")}
              className="hover:text-slate-300 transition-colors"
            >
              Threat Scanner
            </button>
            <button
              type="button"
              onClick={() => setActiveSection("blocklist")}
              className="hover:text-slate-300 transition-colors"
            >
              Firewall Rules
            </button>
            <button
              type="button"
              onClick={() => setActiveSection("reports")}
              className="hover:text-slate-300 transition-colors"
            >
              Incident Reports
            </button>
          </div>
        </div>
      </footer>

      <AccountModal
        open={accountModalOpen}
        onClose={() => setAccountModalOpen(false)}
      />
    </div>
  );
}

export default function App() {
  return (
    <ErrorBoundary>
      <AuthProvider>
        <CyberSentryShell />
      </AuthProvider>
    </ErrorBoundary>
  );
}
