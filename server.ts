import "dotenv/config";
import express from "express";
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import { GoogleGenAI, Type } from "@google/genai";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT) || 3000;

const ai = new GoogleGenAI({
  apiKey: process.env.GEMINI_API_KEY,
  httpOptions: {
    headers: {
      "User-Agent": "aistudio-build",
    },
  },
});

interface ActiveRuleInput {
  ruleId?: string;
  ruleType: string;
  pattern: string;
  severity: string;
}

interface ThreatAnalysisResult {
  verdict: "malicious" | "suspicious" | "safe";
  riskScore: number;
  confidence: number;
  threatCategory: string;
  summary: string;
  nigerianContext: string;
  recommendedAction: string;
  regulatoryAgency: string;
  iocs: string[];
  suggestedBlockRule: {
    ruleType: "domain" | "url" | "sender_id" | "ip_address" | "keyword";
    pattern: string;
    severity: "critical" | "high" | "medium";
    reason: string;
  };
}

function matchActiveRules(targetInput: string, rules: ActiveRuleInput[]) {
  const normalized = targetInput.toLowerCase();
  const matched: ActiveRuleInput[] = [];
  for (const rule of rules) {
    const pat = (rule.pattern || "").trim().toLowerCase();
    if (!pat) continue;
    if (normalized.includes(pat)) {
      matched.push(rule);
    }
  }
  return matched;
}

function extractGeminiStatus(err: unknown): { status: number; message: string } {
  const msg = err instanceof Error ? err.message : String(err);
  if (msg.includes("API_KEY_INVALID") || msg.includes("400")) {
    return { status: 400, message: "Gemini API key is invalid or missing. Check Settings > Secrets." };
  }
  if (msg.includes("PERMISSION_DENIED") || msg.includes("403")) {
    return { status: 403, message: "Gemini API permission denied. Verify your API key in Settings > Secrets." };
  }
  if (msg.includes("RESOURCE_EXHAUSTED") || msg.includes("429")) {
    return { status: 429, message: "AI analysis quota temporarily reached. Please retry shortly." };
  }
  return { status: 500, message: msg || "AI threat analysis failed." };
}

async function startServer() {
  const app = express();
  app.use(express.json({ limit: "1mb" }));

  app.get("/api/health", (_req, res) => {
    res.json({ status: "ok", service: "cybersentry-ng" });
  });

  app.post("/api/analyze-threat", async (req, res) => {
    try {
      const { scanType, targetInput, activeRules } = req.body ?? {};
      const validTypes = ["url", "sms", "email", "payload"];
      if (!validTypes.includes(scanType)) {
        return res.status(400).json({ error: "Invalid scanType. Must be url, sms, email, or payload." });
      }
      if (typeof targetInput !== "string" || targetInput.trim().length === 0) {
        return res.status(400).json({ error: "Target input is required." });
      }
      if (targetInput.length > 2000) {
        return res.status(400).json({ error: "Target input exceeds 2,000 character limit." });
      }

      const rulesList: ActiveRuleInput[] = Array.isArray(activeRules) ? activeRules.slice(0, 100) : [];
      const matchedRules = matchActiveRules(targetInput, rulesList);

      const systemInstruction = `You are CyberSentry NG, Nigeria's specialized AI cybersecurity threat detection and anti-phishing forensic engine.
Analyze the submitted ${scanType} artifact for phishing, social engineering, credential harvesting, malware/payload delivery, domain spoofing, and Nigerian-targeted financial/telecom fraud.
Pay particular attention to Nigerian threat patterns:
- BVN / NIN / ATM / debit card validation scams and fake CBN, NIBSS, EFCC, FIRS, NIMC, or NDLEA notices.
- Impersonation of Nigerian banks (GTBank/GTCO, Zenith Bank, Access Bank, First Bank, UBA, Fidelity, Stanbic IBTC, Sterling, Wema/ALAT) or fintechs (OPay, PalmPay, Kuda, Moniepoint, Flutterwave, Paystack).
- Telecom smishing (MTN, Airtel, Glo, 9mobile) and fake Naira grant/empowerment/lottery links.
- Homograph or typosquatted .ng, .com.ng, .org.ng, or suspicious short-links and newly abused TLDs.
- Technical IOCs (domains, URLs, IP addresses, phone numbers, sender IDs, file hashes, suspicious query parameters).
Keep every field crisp, accurate, and grounded strictly in the provided input. If the input is legitimate and benign, mark verdict as "safe" with low riskScore.`;

      const response = await ai.models.generateContent({
        model: "gemini-4-hydrogen",
        contents: `Scan Type: ${scanType}\nSubmitted Artifact:\n"""\n${targetInput.trim()}\n"""`,
        config: {
          systemInstruction,
          responseMimeType: "application/json",
          responseSchema: {
            type: Type.OBJECT,
            properties: {
              verdict: {
                type: Type.STRING,
                enum: ["malicious", "suspicious", "safe"],
              },
              riskScore: {
                type: Type.INTEGER,
                description: "Risk score from 0 (completely safe) to 100 (critical threat).",
              },
              confidence: {
                type: Type.INTEGER,
                description: "Confidence percentage from 0 to 100.",
              },
              threatCategory: {
                type: Type.STRING,
                description: "Short threat classification under 80 characters.",
              },
              summary: {
                type: Type.STRING,
                description: "Concise 2-3 sentence forensic explanation.",
              },
              nigerianContext: {
                type: Type.STRING,
                description: "Nigerian-specific financial, telecom, regulatory, or regional fraud analysis.",
              },
              recommendedAction: {
                type: Type.STRING,
                description: "Clear remediation and blocking step.",
              },
              regulatoryAgency: {
                type: Type.STRING,
                enum: ["CBN / NIBSS", "ngCERT / NITDA", "EFCC Cybercrime", "NCC / Telecom", "None"],
              },
              iocs: {
                type: Type.ARRAY,
                items: { type: Type.STRING },
                description: "Up to 10 extracted indicators of compromise (domains, URLs, IPs, phones, sender IDs).",
              },
              suggestedBlockRule: {
                type: Type.OBJECT,
                properties: {
                  ruleType: {
                    type: Type.STRING,
                    enum: ["domain", "url", "sender_id", "ip_address", "keyword"],
                  },
                  pattern: { type: Type.STRING },
                  severity: {
                    type: Type.STRING,
                    enum: ["critical", "high", "medium"],
                  },
                  reason: { type: Type.STRING },
                },
                required: ["ruleType", "pattern", "severity", "reason"],
              },
            },
            required: [
              "verdict",
              "riskScore",
              "confidence",
              "threatCategory",
              "summary",
              "nigerianContext",
              "recommendedAction",
              "regulatoryAgency",
              "iocs",
              "suggestedBlockRule",
            ],
          },
        },
      });

      const rawText = (response.text ?? "{}").trim();
      const parsed = JSON.parse(rawText) as ThreatAnalysisResult;

      const blockedByRule = matchedRules.length > 0;
      const clampedRisk = Math.max(0, Math.min(100, Math.round(Number(parsed.riskScore) || 0)));
      const clampedConfidence = Math.max(0, Math.min(100, Math.round(Number(parsed.confidence) || 85)));

      const finalVerdict = blockedByRule && parsed.verdict === "safe" ? "malicious" : parsed.verdict;
      const finalRiskScore = blockedByRule ? Math.max(clampedRisk, 90) : clampedRisk;

      return res.json({
        analysis: {
          ...parsed,
          verdict: finalVerdict,
          riskScore: finalRiskScore,
          confidence: clampedConfidence,
          iocs: Array.isArray(parsed.iocs) ? parsed.iocs.slice(0, 15) : [],
        },
        blockedByRule,
        matchedRules,
      });
    } catch (error) {
      console.error("Error in /api/analyze-threat:", error);
      const { status, message } = extractGeminiStatus(error);
      return res.status(status).json({ error: message });
    }
  });

  app.post("/api/threat-briefing", async (req, res) => {
    try {
      const { threatCategory, targetInput, summary, nigerianContext, regulatoryAgency } = req.body ?? {};
      if (typeof summary !== "string" || summary.trim().length === 0) {
        return res.status(400).json({ error: "Report summary is required to generate an advisory brief." });
      }

      const response = await ai.models.generateContent({
        model: "gemini-4-hydrogen",
        contents: `Generate an executive incident containment and regulatory escalation brief for a Nigerian security team.\nCategory: ${threatCategory ?? "Cyber Threat"}\nArtifact Excerpt: ${String(targetInput ?? "").slice(0, 400)}\nForensic Summary: ${summary}\nNigerian Context: ${nigerianContext ?? "N/A"}\nAgency: ${regulatoryAgency ?? "ngCERT / NITDA"}`,
        config: {
          systemInstruction:
            "You are a senior Nigerian SOC incident commander advising on NDPA compliance, ngCERT escalation, NIBSS fraud containment, and practical defensive controls.",
          responseMimeType: "application/json",
          responseSchema: {
            type: Type.OBJECT,
            properties: {
              headline: { type: Type.STRING },
              executiveSummary: { type: Type.STRING },
              containmentSteps: {
                type: Type.ARRAY,
                items: { type: Type.STRING },
              },
              ndpaComplianceNote: { type: Type.STRING },
              escalationGuidance: { type: Type.STRING },
            },
            required: [
              "headline",
              "executiveSummary",
              "containmentSteps",
              "ndpaComplianceNote",
              "escalationGuidance",
            ],
          },
        },
      });

      const parsed = JSON.parse((response.text ?? "{}").trim());
      return res.json({ briefing: parsed });
    } catch (error) {
      console.error("Error in /api/threat-briefing:", error);
      const { status, message } = extractGeminiStatus(error);
      return res.status(status).json({ error: message });
    }
  });

  if (process.env.NODE_ENV !== "production") {
    const { createServer: createViteServer } = await import("vite");
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, "dist");
    app.use(express.static(distDir));
    app.get("*", (_req, res) => {
      const indexFile = path.join(distDir, "index.html");
      if (fs.existsSync(indexFile)) {
        res.sendFile(indexFile);
      } else {
        res.status(404).send("Build artifacts not found. Run npm run build first.");
      }
    });
  }

  app.listen(PORT, "0.0.0.0", () => {
    console.log(`CyberSentry NG server running on http://0.0.0.0:${PORT}`);
  });
}

startServer();
