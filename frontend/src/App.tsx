import { useEffect, useState } from "react";
import {
  AlertTriangle,
  BarChart3,
  BookOpen,
  FlaskConical,
  Gauge,
  History,
  Lock,
  LogOut,
  Menu,
  ShieldCheck,
  Unlock,
  X,
} from "lucide-react";
import { api } from "./api/client";
import { AnalysisView } from "./components/AnalysisView";
import { ArchitectureView } from "./components/ArchitectureView";
import { AuthView } from "./components/AuthView";
import { BenchmarkView } from "./components/BenchmarkView";
import { DecryptView } from "./components/DecryptView";
import { EncryptView } from "./components/EncryptView";
import { HistoryView } from "./components/HistoryView";
import { TamperView } from "./components/TamperView";
import type { SessionCryptoArtifact, TokenResponse, UserOut } from "./types/api";

type TabId = "encrypt" | "decrypt" | "analysis" | "tamper" | "benchmark" | "history" | "architecture";

const NAV_ITEMS: { id: TabId; label: string; icon: typeof Lock }[] = [
  { id: "encrypt", label: "Encrypt", icon: Lock },
  { id: "decrypt", label: "Decrypt", icon: Unlock },
  { id: "analysis", label: "Analysis", icon: BarChart3 },
  { id: "tamper", label: "Tamper Test", icon: FlaskConical },
  { id: "benchmark", label: "Benchmark", icon: Gauge },
  { id: "history", label: "History", icon: History },
  { id: "architecture", label: "Architecture", icon: BookOpen },
];

export function App() {
  const [token, setToken] = useState<string | null>(() => sessionStorage.getItem("pxc_token"));
  const [user, setUser] = useState<UserOut | null>(null);
  const [activeTab, setActiveTab] = useState<TabId>("encrypt");
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  // Ephemeral in-memory handoff between Encrypt -> Decrypt / Tamper Test / Analysis (never written to disk)
  const [sessionArtifact, setSessionArtifact] = useState<SessionCryptoArtifact | null>(null);
  const [analysisInput, setAnalysisInput] = useState<{ file?: File; sampleName?: string } | null>(null);

  useEffect(() => {
    if (!token) {
      setUser(null);
      return;
    }
    api
      .me(token)
      .then((u) => setUser(u))
      .catch(() => {
        sessionStorage.removeItem("pxc_token");
        setToken(null);
        setUser(null);
      });
  }, [token]);

  function handleAuthenticated(res: TokenResponse) {
    sessionStorage.setItem("pxc_token", res.access_token);
    setToken(res.access_token);
    setUser(res.user);
    setActiveTab("encrypt");
  }

  function handleLogout() {
    sessionStorage.removeItem("pxc_token");
    setToken(null);
    setUser(null);
    setSessionArtifact(null);
    setAnalysisInput(null);
  }

  if (!token || !user) {
    return <AuthView onAuthenticated={handleAuthenticated} />;
  }

  return (
    <div className="flex min-h-screen flex-col bg-slate-950 text-slate-100 md:flex-row">
      {/* Side Navigation (UI-1) */}
      <aside className="border-b border-slate-800 bg-slate-900 md:flex md:w-64 md:shrink-0 md:flex-col md:border-r md:border-b-0">
        <div className="flex items-center justify-between px-4 py-4">
          <div className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-sky-500/20 text-sky-400 ring-1 ring-sky-500/40">
              <ShieldCheck className="h-5 w-5" aria-hidden="true" />
            </div>
            <div>
              <h1 className="text-base font-bold leading-tight text-white">PixelCipher</h1>
              <p className="text-[11px] text-slate-400">AES-256-GCM Lab</p>
            </div>
          </div>

          <button
            type="button"
            aria-label={mobileMenuOpen ? "Close navigation" : "Open navigation"}
            onClick={() => setMobileMenuOpen((v) => !v)}
            className="rounded-lg border border-slate-700 p-2 text-slate-200 md:hidden"
          >
            {mobileMenuOpen ? <X className="h-4 w-4" /> : <Menu className="h-4 w-4" />}
          </button>
        </div>

        <nav
          aria-label="Main navigation"
          className={`${mobileMenuOpen ? "block" : "hidden"} space-y-1 px-3 pb-4 md:block md:flex-1`}
        >
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  setActiveTab(item.id);
                  setMobileMenuOpen(false);
                }}
                className={`flex w-full items-center gap-2.5 rounded-lg px-3 py-2.5 text-sm font-medium transition ${
                  active
                    ? "bg-sky-600 text-white shadow"
                    : "text-slate-300 hover:bg-slate-800 hover:text-white"
                }`}
              >
                <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                {item.label}
              </button>
            );
          })}
        </nav>

        <div className="border-t border-slate-800 px-4 py-3">
          <div className="mb-2 flex items-center justify-between text-xs">
            <span className="text-slate-400">Signed in as</span>
            <span className="font-mono font-semibold text-sky-300">{user.username}</span>
          </div>
          <button
            type="button"
            onClick={handleLogout}
            className="flex w-full items-center justify-center gap-2 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs font-medium text-slate-200 transition hover:border-rose-600 hover:text-rose-200"
          >
            <LogOut className="h-3.5 w-3.5" aria-hidden="true" />
            Log Out
          </button>
        </div>
      </aside>

      {/* Main Content Area */}
      <main className="flex-1 overflow-y-auto px-4 py-5 sm:px-6 lg:px-8">
        <div className="mx-auto max-w-6xl space-y-6">
          {/* Mandatory Educational Prototype Notice (3.6.4) */}
          <div
            role="note"
            className="flex items-center gap-2.5 rounded-xl border border-amber-700/50 bg-amber-950/25 px-4 py-2.5 text-xs text-amber-200"
          >
            <AlertTriangle className="h-4 w-4 shrink-0 text-amber-400" aria-hidden="true" />
            <span>
              Educational prototype — not a certified security product. Process only synthetic or
              non-sensitive images.
            </span>
          </div>

          {activeTab === "encrypt" && (
            <EncryptView
              token={token}
              onArtifactCreated={(artifact, nav) => {
                setSessionArtifact(artifact);
                if (nav) setActiveTab(nav);
              }}
              onAnalyzeSample={(inp) => {
                setAnalysisInput(inp);
                setActiveTab("analysis");
              }}
            />
          )}
          {activeTab === "decrypt" && (
            <DecryptView token={token} sessionArtifact={sessionArtifact} />
          )}
          {activeTab === "analysis" && (
            <AnalysisView token={token} initialInput={analysisInput} />
          )}
          {activeTab === "tamper" && (
            <TamperView token={token} sessionArtifact={sessionArtifact} />
          )}
          {activeTab === "benchmark" && <BenchmarkView token={token} />}
          {activeTab === "history" && <HistoryView token={token} />}
          {activeTab === "architecture" && <ArchitectureView />}
        </div>
      </main>
    </div>
  );
}

export default App;
