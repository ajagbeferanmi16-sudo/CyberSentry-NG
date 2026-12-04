import React, { createContext, useContext, useEffect, useState, useCallback } from "react";
import {
  onAuthStateChanged,
  signInWithPopup,
  signOut as firebaseSignOut,
  User,
} from "firebase/auth";
import {
  collection,
  deleteDoc,
  doc,
  getDoc,
  increment,
  onSnapshot,
  query,
  serverTimestamp,
  setDoc,
  updateDoc,
  where,
} from "firebase/firestore";
import {
  auth,
  db,
  googleProvider,
  handleFirestoreError,
  OperationType,
} from "../lib/firebase";
import {
  BlockedRule,
  BLUEPRINT_LIMITS,
  ReportStatus,
  RuleSeverity,
  RuleType,
  ScanType,
  ThreatAnalysisPayload,
  ThreatReport,
  UserProfile,
} from "../types/security";

interface AuthContextValue {
  user: User | null;
  profile: UserProfile | null;
  authReady: boolean;
  authBusy: boolean;
  authError: string | null;
  reports: ThreatReport[];
  rules: BlockedRule[];
  dataLoading: boolean;
  signInWithGoogle: () => Promise<User | null>;
  signOut: () => Promise<void>;
  updateOrganization: (organization: string) => Promise<void>;
  saveThreatReport: (params: {
    scanType: ScanType;
    targetInput: string;
    analysis: ThreatAnalysisPayload;
    blocked: boolean;
    status: ReportStatus;
    overrideUser?: User | null;
  }) => Promise<string>;
  updateReportStatus: (
    reportId: string,
    status: ReportStatus,
    blocked: boolean
  ) => Promise<void>;
  deleteThreatReport: (reportId: string) => Promise<void>;
  createBlockRule: (params: {
    ruleType: RuleType;
    pattern: string;
    reason: string;
    severity: RuleSeverity;
    overrideUser?: User | null;
  }) => Promise<string>;
  toggleBlockRule: (ruleId: string, active: boolean) => Promise<void>;
  recordRuleHit: (ruleId: string) => Promise<void>;
  deleteBlockRule: (ruleId: string) => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

function makeValidId(prefix: string): string {
  const rand = Math.random().toString(36).slice(2, 10);
  const ts = Date.now().toString(36);
  return `${prefix}_${ts}_${rand}`.replace(/[^a-zA-Z0-9_-]/g, "").slice(0, 64);
}

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [profile, setProfile] = useState<UserProfile | null>(null);
  const [authReady, setAuthReady] = useState(false);
  const [authBusy, setAuthBusy] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);
  const [reports, setReports] = useState<ThreatReport[]>([]);
  const [rules, setRules] = useState<BlockedRule[]>([]);
  const [dataLoading, setDataLoading] = useState(false);

  const ensureUserProfile = useCallback(async (firebaseUser: User) => {
    const userRef = doc(db, "users", firebaseUser.uid);
    try {
      const snap = await getDoc(userRef);
      const email = (firebaseUser.email || "analyst@cybersentry.ng").slice(0, 254);
      const displayName = (
        firebaseUser.displayName ||
        email.split("@")[0] ||
        "Security Analyst"
      ).slice(0, BLUEPRINT_LIMITS.MAX_DISPLAY_NAME);
      const photoURL = (firebaseUser.photoURL || "").slice(0, 500);

      if (!snap.exists()) {
        const newProfile: UserProfile = {
          uid: firebaseUser.uid,
          email,
          displayName,
          organization: "Nigeria Cyber Defense Team",
          ...(photoURL ? { photoURL } : {}),
          role: "analyst",
          createdAt: serverTimestamp(),
          updatedAt: serverTimestamp(),
        };
        await setDoc(userRef, newProfile);
        setProfile(newProfile);
      } else {
        setProfile(snap.data() as UserProfile);
      }
    } catch (err) {
      handleFirestoreError(err, OperationType.WRITE, `users/${firebaseUser.uid}`);
    }
  }, []);

  useEffect(() => {
    const unsub = onAuthStateChanged(auth, async (firebaseUser) => {
      setUser(firebaseUser);
      setAuthError(null);
      if (firebaseUser) {
        await ensureUserProfile(firebaseUser).catch((err) => {
          console.error("Failed syncing profile:", err);
        });
      } else {
        setProfile(null);
        setReports([]);
        setRules([]);
      }
      setAuthReady(true);
    });
    return () => unsub();
  }, [ensureUserProfile]);

  useEffect(() => {
    if (!authReady || !user) {
      setDataLoading(false);
      return;
    }

    setDataLoading(true);
    const reportsQuery = query(
      collection(db, "threatReports"),
      where("ownerId", "==", user.uid)
    );

    const rulesQuery = query(
      collection(db, "blockedRules"),
      where("ownerId", "==", user.uid)
    );

    const toMillis = (val: unknown): number => {
      if (!val) return Date.now();
      if (typeof val === "object" && val !== null && "toMillis" in val) {
        return (val as { toMillis: () => number }).toMillis();
      }
      if (typeof val === "object" && val !== null && "seconds" in val) {
        return ((val as { seconds: number }).seconds ?? 0) * 1000;
      }
      return 0;
    };

    let reportsLoaded = false;
    let rulesLoaded = false;

    const unsubReports = onSnapshot(
      reportsQuery,
      (snapshot) => {
        const items = snapshot.docs
          .map((d) => d.data() as ThreatReport)
          .sort((a, b) => toMillis(b.createdAt) - toMillis(a.createdAt));
        setReports(items);
        reportsLoaded = true;
        if (rulesLoaded) setDataLoading(false);
      },
      (error) => {
        setDataLoading(false);
        handleFirestoreError(error, OperationType.LIST, "threatReports");
      }
    );

    const unsubRules = onSnapshot(
      rulesQuery,
      (snapshot) => {
        const items = snapshot.docs
          .map((d) => d.data() as BlockedRule)
          .sort((a, b) => toMillis(b.createdAt) - toMillis(a.createdAt));
        setRules(items);
        rulesLoaded = true;
        if (reportsLoaded) setDataLoading(false);
      },
      (error) => {
        setDataLoading(false);
        handleFirestoreError(error, OperationType.LIST, "blockedRules");
      }
    );

    return () => {
      unsubReports();
      unsubRules();
    };
  }, [authReady, user]);

  const signInWithGoogle = useCallback(async (): Promise<User | null> => {
    setAuthBusy(true);
    setAuthError(null);
    try {
      const cred = await signInWithPopup(auth, googleProvider);
      await ensureUserProfile(cred.user);
      return cred.user;
    } catch (err) {
      const message =
        err instanceof Error ? err.message : "Google Sign-In failed. Please try again.";
      setAuthError(message);
      return null;
    } finally {
      setAuthBusy(false);
    }
  }, [ensureUserProfile]);

  const signOut = useCallback(async () => {
    setAuthBusy(true);
    try {
      await firebaseSignOut(auth);
      setProfile(null);
      setReports([]);
      setRules([]);
    } finally {
      setAuthBusy(false);
    }
  }, []);

  const updateOrganization = useCallback(
    async (organization: string) => {
      if (!user) throw new Error("Authentication required.");
      const cleaned = organization.trim().slice(0, BLUEPRINT_LIMITS.MAX_ORG_LEN);
      const userRef = doc(db, "users", user.uid);
      try {
        await updateDoc(userRef, {
          organization: cleaned,
          updatedAt: serverTimestamp(),
        });
        setProfile((prev) => (prev ? { ...prev, organization: cleaned } : prev));
      } catch (err) {
        handleFirestoreError(err, OperationType.UPDATE, `users/${user.uid}`);
      }
    },
    [user]
  );

  const saveThreatReport = useCallback(
    async ({
      scanType,
      targetInput,
      analysis,
      blocked,
      status,
      overrideUser,
    }: {
      scanType: ScanType;
      targetInput: string;
      analysis: ThreatAnalysisPayload;
      blocked: boolean;
      status: ReportStatus;
      overrideUser?: User | null;
    }): Promise<string> => {
      const activeUser = overrideUser ?? user;
      if (!activeUser) throw new Error("Sign in to save threat reports.");

      const reportId = makeValidId("rep");
      const boundedIocs = (analysis.iocs || [])
        .map((ioc) => String(ioc).trim().slice(0, BLUEPRINT_LIMITS.MAX_IOC_LEN))
        .filter(Boolean)
        .slice(0, BLUEPRINT_LIMITS.MAX_IOC_COUNT);

      const payload: ThreatReport = {
        reportId,
        ownerId: activeUser.uid,
        scanType,
        targetInput: targetInput.trim().slice(0, BLUEPRINT_LIMITS.MAX_TARGET_INPUT),
        verdict: analysis.verdict,
        riskScore: Math.max(0, Math.min(100, Math.round(analysis.riskScore))),
        confidence: Math.max(0, Math.min(100, Math.round(analysis.confidence))),
        threatCategory: (analysis.threatCategory || "Suspicious Activity")
          .trim()
          .slice(0, BLUEPRINT_LIMITS.MAX_CATEGORY_LEN),
        summary: (analysis.summary || "Threat inspection completed.")
          .trim()
          .slice(0, BLUEPRINT_LIMITS.MAX_SUMMARY_LEN),
        nigerianContext: (analysis.nigerianContext || "")
          .trim()
          .slice(0, BLUEPRINT_LIMITS.MAX_CONTEXT_LEN),
        recommendedAction: (analysis.recommendedAction || "Monitor and block suspicious origin.")
          .trim()
          .slice(0, BLUEPRINT_LIMITS.MAX_ACTION_LEN),
        iocs: boundedIocs,
        blocked,
        status,
        regulatoryAgency: (analysis.regulatoryAgency || "None")
          .trim()
          .slice(0, BLUEPRINT_LIMITS.MAX_AGENCY_LEN),
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      };

      const reportRef = doc(db, "threatReports", reportId);
      try {
        await setDoc(reportRef, payload);
        return reportId;
      } catch (err) {
        handleFirestoreError(err, OperationType.CREATE, `threatReports/${reportId}`);
      }
    },
    [user]
  );

  const updateReportStatus = useCallback(
    async (reportId: string, status: ReportStatus, blocked: boolean) => {
      if (!user) throw new Error("Authentication required.");
      const reportRef = doc(db, "threatReports", reportId);
      try {
        await updateDoc(reportRef, {
          status,
          blocked,
          updatedAt: serverTimestamp(),
        });
      } catch (err) {
        handleFirestoreError(err, OperationType.UPDATE, `threatReports/${reportId}`);
      }
    },
    [user]
  );

  const deleteThreatReport = useCallback(
    async (reportId: string) => {
      if (!user) throw new Error("Authentication required.");
      const reportRef = doc(db, "threatReports", reportId);
      try {
        await deleteDoc(reportRef);
      } catch (err) {
        handleFirestoreError(err, OperationType.DELETE, `threatReports/${reportId}`);
      }
    },
    [user]
  );

  const createBlockRule = useCallback(
    async ({
      ruleType,
      pattern,
      reason,
      severity,
      overrideUser,
    }: {
      ruleType: RuleType;
      pattern: string;
      reason: string;
      severity: RuleSeverity;
      overrideUser?: User | null;
    }): Promise<string> => {
      const activeUser = overrideUser ?? user;
      if (!activeUser) throw new Error("Sign in to add blocklist rules.");

      const cleanedPattern = pattern.trim().slice(0, BLUEPRINT_LIMITS.MAX_PATTERN_LEN);
      if (!cleanedPattern) throw new Error("Block pattern cannot be empty.");

      const ruleId = makeValidId("rule");
      const payload: BlockedRule = {
        ruleId,
        ownerId: activeUser.uid,
        ruleType,
        pattern: cleanedPattern,
        reason: (reason.trim() || "Blocked via CyberSentry NG Threat Shield").slice(
          0,
          BLUEPRINT_LIMITS.MAX_REASON_LEN
        ),
        severity,
        active: true,
        hitCount: 0,
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      };

      const ruleRef = doc(db, "blockedRules", ruleId);
      try {
        await setDoc(ruleRef, payload);
        return ruleId;
      } catch (err) {
        handleFirestoreError(err, OperationType.CREATE, `blockedRules/${ruleId}`);
      }
    },
    [user]
  );

  const toggleBlockRule = useCallback(
    async (ruleId: string, active: boolean) => {
      if (!user) throw new Error("Authentication required.");
      const ruleRef = doc(db, "blockedRules", ruleId);
      try {
        await updateDoc(ruleRef, {
          active,
          updatedAt: serverTimestamp(),
        });
      } catch (err) {
        handleFirestoreError(err, OperationType.UPDATE, `blockedRules/${ruleId}`);
      }
    },
    [user]
  );

  const recordRuleHit = useCallback(
    async (ruleId: string) => {
      if (!user) return;
      const ruleRef = doc(db, "blockedRules", ruleId);
      try {
        await updateDoc(ruleRef, {
          hitCount: increment(1),
          updatedAt: serverTimestamp(),
        });
      } catch (err) {
        handleFirestoreError(err, OperationType.UPDATE, `blockedRules/${ruleId}`);
      }
    },
    [user]
  );

  const deleteBlockRule = useCallback(
    async (ruleId: string) => {
      if (!user) throw new Error("Authentication required.");
      const ruleRef = doc(db, "blockedRules", ruleId);
      try {
        await deleteDoc(ruleRef);
      } catch (err) {
        handleFirestoreError(err, OperationType.DELETE, `blockedRules/${ruleId}`);
      }
    },
    [user]
  );

  return (
    <AuthContext.Provider
      value={{
        user,
        profile,
        authReady,
        authBusy,
        authError,
        reports,
        rules,
        dataLoading,
        signInWithGoogle,
        signOut,
        updateOrganization,
        saveThreatReport,
        updateReportStatus,
        deleteThreatReport,
        createBlockRule,
        toggleBlockRule,
        recordRuleHit,
        deleteBlockRule,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside AuthProvider.");
  return ctx;
}
