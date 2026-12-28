import {
  Activity,
  Archive,
  BookOpen,
  Bot,
  Boxes,
  Building2,
  Calculator,
  ClipboardCheck,
  DownloadCloud,
  FileArchive,
  FileCheck2,
  GitCompare,
  Home,
  Layers,
  LayoutDashboard,
  Library,
  Lock,
  LogOut,
  type LucideIcon,
  Moon,
  Network,
  PlayCircle,
  Plug,
  Scale,
  ScanLine,
  Settings,
  ShoppingCart,
  Sparkles,
  Sun,
} from "lucide-react";
import { Fragment, Suspense } from "react";
import { useQuery } from "@tanstack/react-query";
import { Link, Outlet, useLocation, useNavigate } from "react-router-dom";

import { SecurityPostureBanner } from "@/components/common/SecurityPostureBanner";
import { useSession } from "@/hooks/use-session";
import { useTheme } from "@/hooks/use-theme";
import { api } from "@/lib/api";
import { IS_DEMO } from "@/lib/demo";
import { signOut } from "@/lib/http";
import { cn } from "@/lib/utils";

type NavMeta = { label: string; description: string; crumb: string; icon: LucideIcon };

/** Route metadata — colocated with the layout so adding a route is one edit. */
const NAV_META: Record<string, NavMeta> = {
  "/": { label: "Home", description: "Welcome + onboarding", crumb: "Welcome to Evidentia", icon: Home },
  "/demo": { label: "Watch it run", description: "CLI recording (Tier 0 cast)", crumb: "CLI recording", icon: PlayCircle },
  "/dashboard": { label: "Dashboard", description: "Saved gap reports", crumb: "Saved gap reports", icon: LayoutDashboard },
  "/frameworks": { label: "Frameworks", description: "Browse the bundled catalogs", crumb: "Catalog browser", icon: Layers },
  "/gap/analyze": { label: "Gap Analyze", description: "Run a gap analysis", crumb: "Run a gap analysis", icon: ScanLine },
  "/gap/diff": { label: "Gap Diff", description: "Compare two reports", crumb: "Compare two reports", icon: GitCompare },
  "/risk/generate": { label: "Risk Generate", description: "AI risk statements", crumb: "AI risk statements", icon: Sparkles },
  "/explain": { label: "Explain Control", description: "Plain-English control help", crumb: "Explain a control", icon: BookOpen },
  "/poam": { label: "POA&M", description: "Plan of Action & Milestones", crumb: "Plan of Action & Milestones", icon: ClipboardCheck },
  "/conmon": { label: "Continuous Monitoring", description: "Monitoring cadences", crumb: "Monitoring cadences", icon: Activity },
  "/tprm": { label: "TPRM", description: "Third-party risk", crumb: "Third-party risk", icon: Building2 },
  "/governance": { label: "Governance", description: "Challenges, metrics, workflows", crumb: "Governance console", icon: Scale },
  "/retention": { label: "Retention", description: "Records retention + legal hold", crumb: "Retention records", icon: Archive },
  "/evidence": { label: "Evidence", description: "WORM evidence store", crumb: "Evidence lineage", icon: FileArchive },
  "/model-risk": { label: "Model Risk", description: "SR 11-7 model inventory", crumb: "Model risk inventory", icon: Boxes },
  "/ai-gov": { label: "AI Governance", description: "EU AI Act / NIST AI RMF registry", crumb: "AI governance", icon: Bot },
  "/ai-gov/acquisitions": { label: "AI Acquisitions", description: "OMB M-25-22 procurement lifecycle", crumb: "AI acquisitions", icon: ShoppingCart },
  "/traceability": { label: "Traceability", description: "Control ↔ threat matrix", crumb: "Traceability matrix", icon: Network },
  "/collect": { label: "Collect", description: "Evidence collectors", crumb: "Evidence collection", icon: DownloadCloud },
  "/integrations": { label: "Integrations", description: "Jira / ServiceNow / BI", crumb: "Integrations", icon: Plug },
  "/catalog": { label: "Catalog mgmt", description: "Import / crosswalk / license", crumb: "Catalog management", icon: Library },
  "/risk/quantify": { label: "Risk Quantify", description: "FAIR risk quantification", crumb: "FAIR quantification", icon: Calculator },
  "/oscal": { label: "OSCAL Verify", description: "Verify an Assessment Result", crumb: "OSCAL verify", icon: FileCheck2 },
  "/settings": { label: "Settings", description: "Config + LLM + air-gap", crumb: "Configuration", icon: Settings },
};

/**
 * Grouped navigation rail. The Tier-0 cast (`/demo`) only exists in the static
 * `VITE_DEMO` bundle, so it joins the top group only when `IS_DEMO`.
 */
const NAV_GROUPS: { label: string | null; items: string[] }[] = [
  { label: null, items: IS_DEMO ? ["/", "/demo"] : ["/"] },
  { label: "Analyze", items: ["/gap/analyze", "/gap/diff", "/risk/generate", "/risk/quantify", "/explain"] },
  { label: "Govern", items: ["/poam", "/conmon", "/tprm", "/governance", "/retention", "/evidence", "/model-risk", "/ai-gov", "/ai-gov/acquisitions", "/oscal", "/traceability"] },
  { label: "Connect", items: ["/collect", "/integrations"] },
  { label: "Library", items: ["/dashboard", "/frameworks", "/catalog"] },
  { label: "Configure", items: ["/settings"] },
];

function isActive(to: string, path: string): boolean {
  return to === "/" ? path === "/" : path.startsWith(to);
}

/**
 * The single most specific nav key matching `path` — longest prefix wins.
 *
 * Nested routes (`/ai-gov/acquisitions` under `/ai-gov`) would otherwise
 * match their parent too, lighting up two rail entries and picking the
 * parent's breadcrumb.
 */
function activeNavKey(path: string): string {
  return (
    NAV_GROUPS.flatMap((g) => g.items)
      .filter((k) => isActive(k, path))
      .sort((a, b) => b.length - a.length)[0] ?? "/"
  );
}

function crumbFor(path: string): { label: string; crumb: string } {
  if (path.startsWith("/frameworks/")) {
    return { label: "Frameworks", crumb: "Catalog detail" };
  }
  const key = activeNavKey(path);
  const m = NAV_META[key];
  return m ? { label: m.label, crumb: m.crumb } : { label: "Evidentia", crumb: "" };
}

export function AppLayout() {
  const { pathname } = useLocation();
  const navigate = useNavigate();
  const { theme, toggle } = useTheme();
  const { signedIn } = useSession();
  const dark = theme === "dark";
  // Resolved once per render rather than per nav item: the rail maps over
  // every key, and each lookup would otherwise re-scan the whole set.
  const activeKey = activeNavKey(pathname);

  const { data: health, isError: healthError } = useQuery({
    queryKey: ["health"],
    queryFn: () => api.health(),
    refetchInterval: 15_000,
  });

  const { data: airGap } = useQuery({
    queryKey: ["air-gap"],
    queryFn: () => api.doctorCheckAirGap(),
    staleTime: 60_000,
  });

  const { data: llm } = useQuery({
    queryKey: ["llm-status"],
    queryFn: () => api.llmStatus(),
    staleTime: 60_000,
  });

  const connected = health?.status === "ok" && !healthError;
  const offline = Boolean(airGap?.air_gapped);
  const model = llm?.configured_model?.replace(/^.*\//, "");
  const { label: crumbLabel, crumb } = crumbFor(pathname);

  return (
    <div className="flex min-h-screen bg-background text-foreground">
      {/* ── Deep-navy brand nav rail ── */}
      <aside
        className="sticky top-0 hidden h-screen w-64 shrink-0 flex-col border-r border-chrome-border bg-chrome text-chrome-foreground md:flex"
        aria-label="Primary navigation"
      >
        <Link to="/" className="flex items-center gap-3 px-5 pb-4 pt-5">
          <img
            src="/logo-transparent-background/evidentia-mark-cream.svg"
            alt=""
            className="h-9 w-auto shrink-0"
          />
          <span className="flex flex-col leading-tight">
            <span className="text-lg font-semibold tracking-tight text-cream">Evidentia</span>
            <span className="mt-0.5 text-[0.66rem] uppercase tracking-[0.06em] text-chrome-muted">
              Compliance console
            </span>
          </span>
        </Link>

        <nav className="flex flex-1 flex-col gap-0.5 overflow-y-auto px-3 pb-4">
          {NAV_GROUPS.map((group, i) => (
            <Fragment key={group.label ?? `g${i}`}>
              {group.label && (
                <div className="px-2.5 pb-1 pt-4 text-[0.65rem] font-semibold uppercase tracking-[0.09em] text-chrome-muted">
                  {group.label}
                </div>
              )}
              {group.items.map((to) => {
                const active = to === activeKey;
                const m = NAV_META[to];
                if (!m) return null;
                const Icon = m.icon;
                return (
                  <Link
                    key={to}
                    to={to}
                    className={cn(
                      "relative flex items-start gap-2.5 rounded-md px-2.5 py-2 transition-colors",
                      active
                        ? "bg-chrome-active text-cream-soft"
                        : "text-[hsl(var(--chrome-fg)/0.82)] hover:bg-chrome-hover hover:text-chrome-foreground",
                    )}
                    aria-current={active ? "page" : undefined}
                  >
                    {active && (
                      <span
                        className="absolute -left-3 bottom-1.5 top-1.5 w-[3px] rounded-r bg-primary"
                        aria-hidden
                      />
                    )}
                    <Icon className="mt-0.5 h-[17px] w-[17px] shrink-0 opacity-90" aria-hidden />
                    <span className="flex min-w-0 flex-col">
                      <span className="text-[0.86rem] font-medium">{m.label}</span>
                      <span
                        className={cn(
                          "truncate text-[0.68rem]",
                          active ? "text-[hsl(var(--chrome-fg)/0.6)]" : "text-chrome-muted",
                        )}
                      >
                        {m.description}
                      </span>
                    </span>
                  </Link>
                );
              })}
            </Fragment>
          ))}
        </nav>

        <div
          className="mx-3 mb-3.5 flex flex-col gap-2 rounded-md border border-chrome-border bg-[hsl(var(--chrome-bg-2)/0.6)] px-3 py-2.5"
          aria-label="Backend status"
        >
          <div className="flex items-center justify-between gap-2 text-[0.72rem]">
            <span className="inline-flex items-center gap-1.5 whitespace-nowrap text-chrome-muted">
              <span
                className={cn("h-[7px] w-[7px] rounded-full", connected ? "bg-success" : "bg-destructive")}
                aria-hidden
              />
              Backend
            </span>
            <span className="font-mono text-[0.7rem] text-chrome-foreground">
              {health?.version ? `v${health.version}` : "…"}
            </span>
          </div>
          <div className="flex items-center justify-between gap-2 text-[0.72rem]">
            <span className="text-chrome-muted">Air-gap</span>
            {offline ? (
              <span className="rounded-full border border-[hsl(var(--primary)/0.5)] bg-[hsl(var(--primary)/0.16)] px-1.5 py-0.5 text-[0.64rem] font-semibold tracking-wide text-cream-soft">
                ready
              </span>
            ) : (
              <span className="font-mono text-[0.7rem] text-chrome-foreground">off</span>
            )}
          </div>
          {model && (
            <div className="flex items-center justify-between gap-2 text-[0.72rem]">
              <span className="text-chrome-muted">Model</span>
              <span
                className="max-w-[8.5rem] truncate font-mono text-[0.7rem] text-chrome-foreground"
                title={llm?.configured_model}
              >
                {model}
              </span>
            </div>
          )}
        </div>
      </aside>

      {/* ── Workspace ── */}
      <div className="flex min-w-0 flex-1 flex-col">
        <SecurityPostureBanner />
        <nav aria-label="Mobile navigation" className="border-b border-border px-4 py-3 md:hidden">
          <label htmlFor="mobile-page" className="sr-only">Page</label>
          <select
            id="mobile-page"
            value={activeKey}
            onChange={(event) => navigate(event.target.value)}
            className="h-10 w-full rounded-md border border-input bg-background px-3 text-sm"
          >
            {NAV_GROUPS.map((group, index) => {
              const options = group.items.map((to) => (
                <option key={to} value={to}>{NAV_META[to].label}</option>
              ));
              return group.label ? (
                <optgroup key={group.label} label={group.label}>{options}</optgroup>
              ) : <Fragment key={index}>{options}</Fragment>;
            })}
          </select>
        </nav>
        <header className="sticky top-0 z-20 flex min-h-[58px] flex-wrap items-center justify-between gap-2 border-b border-border bg-[hsl(var(--background)/0.85)] px-4 py-2 backdrop-blur sm:px-8">
          <div className="flex min-w-0 items-center gap-2 text-[0.92rem]">
            <span className="font-semibold tracking-tight">{crumbLabel}</span>
            <span className="hidden text-[0.8rem] text-muted-foreground lg:inline">· {crumb}</span>
          </div>
          <div className="flex items-center gap-3.5">
            {offline && (
              <span
                className="inline-flex items-center gap-1.5 rounded-full border border-border-strong px-2.5 py-1 text-[0.72rem] text-muted-foreground"
                title="All subsystems are air-gap ready."
              >
                <Lock className="h-3 w-3 text-success" aria-hidden />
                air-gapped
              </span>
            )}
            <span
              className={cn(
                "inline-flex items-center gap-1.5 text-[0.8rem]",
                connected ? "text-muted-foreground" : "text-destructive",
              )}
              aria-live="polite"
            >
              <span
                className={cn("h-2 w-2 rounded-full", connected ? "bg-success" : "bg-destructive")}
                aria-hidden
              />
              {connected ? "connected" : "disconnected"}
            </span>
            <button
              type="button"
              onClick={toggle}
              className="inline-flex h-[34px] w-[34px] items-center justify-center rounded-md border border-border bg-card text-muted-foreground transition-colors hover:border-[hsl(var(--primary)/0.4)] hover:bg-accent hover:text-accent-foreground"
              aria-label={dark ? "Switch to light mode" : "Switch to dark mode"}
              title="Toggle theme"
            >
              {dark ? <Sun className="h-[17px] w-[17px]" aria-hidden /> : <Moon className="h-[17px] w-[17px]" aria-hidden />}
            </button>
            {signedIn && (
              <button
                type="button"
                onClick={signOut}
                className="inline-flex h-[34px] items-center gap-1.5 rounded-md border border-border bg-card px-2.5 text-[0.8rem] text-muted-foreground transition-colors hover:border-[hsl(var(--primary)/0.4)] hover:bg-accent hover:text-accent-foreground"
              >
                <LogOut className="h-[15px] w-[15px]" aria-hidden />
                Sign out
              </button>
            )}
          </div>
        </header>

        <main className="mx-auto w-full max-w-[1180px] flex-1 px-4 pb-12 pt-6 sm:px-8 sm:pt-9">
          <Suspense
            fallback={
              <div className="grid place-items-center py-24 text-sm text-muted-foreground">
                Loading…
              </div>
            }
          >
            <Outlet />
          </Suspense>
        </main>

        <footer className="border-t border-border py-4 text-center text-[0.74rem] text-muted-foreground">
          Evidentia is open source under Apache-2.0. ·{" "}
          <a
            href="https://github.com/polycentric-labs/evidentia"
            className="underline-offset-[3px] hover:text-primary hover:underline"
            target="_blank"
            rel="noreferrer"
          >
            Source on GitHub
          </a>
        </footer>
      </div>
    </div>
  );
}
