import React from 'react';
import { Link } from 'react-router-dom';
import {
  ShieldAlert,
  Search,
  BellRing,
  FileText,
  ArrowRight,
  ShieldCheck,
  Terminal,
  Zap,
  Activity,
  CheckCircle2,
  Server,
  Lock
} from 'lucide-react';
import { FeatureCard } from '../components/FeatureCard';
import { useHealth } from '../hooks/useHealth';

export const LandingPage: React.FC = () => {
  const { health, loading } = useHealth();

  return (
    <div className="relative overflow-hidden">
      
      {/* BACKGROUND GRADIENT ORBS */}
      <div className="absolute top-0 left-1/2 -translate-x-1/2 w-full max-w-7xl h-[600px] bg-gradient-to-b from-cyan-500/10 via-blue-600/5 to-transparent blur-3xl pointer-events-none" />
      <div className="absolute top-[30%] right-0 w-96 h-96 bg-cyan-500/5 blur-3xl pointer-events-none" />

      {/* HERO SECTION */}
      <section className="relative pt-16 pb-20 md:pt-24 md:pb-28 border-b border-slate-800/80 cyber-grid">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 text-center relative z-10">
          
          {/* Badge */}
          <div className="inline-flex items-center gap-2 px-3.5 py-1.5 rounded-full bg-cyan-950/60 border border-cyan-500/30 text-cyan-400 text-xs font-mono font-medium mb-8 backdrop-blur-md">
            <ShieldCheck className="w-3.5 h-3.5" />
            <span>SMB-Optimized Cybersecurity SaaS Baseline</span>
            <span className="w-1.5 h-1.5 rounded-full bg-cyan-400 animate-pulse" />
          </div>

          {/* Hero Main Heading */}
          <h1 className="text-5xl sm:text-6xl md:text-7xl font-extrabold tracking-tight text-white mb-6">
            <span className="bg-gradient-to-r from-white via-slate-100 to-slate-300 bg-clip-text text-transparent">
              THREAT
            </span>
            <span className="text-cyan-400 drop-shadow-[0_0_25px_rgba(6,182,212,0.4)]">
              VIEW
            </span>
          </h1>

          {/* Tagline */}
          <p className="text-xl sm:text-2xl font-semibold text-slate-300 max-w-3xl mx-auto mb-4 tracking-wide">
            "Actionable Threat Intelligence for SMBs"
          </p>

          <p className="text-base text-slate-400 max-w-2xl mx-auto mb-10 leading-relaxed">
            Collect, normalize, analyze, and convert raw global threat indicators into straightforward, prioritize-first security insights designed specifically for small & medium businesses.
          </p>

          {/* CTA Buttons */}
          <div className="flex flex-col sm:flex-row items-center justify-center gap-4 mb-16">
            <Link
              to="/register"
              className="w-full sm:w-auto px-8 py-3.5 rounded-xl bg-gradient-to-r from-cyan-500 to-blue-600 hover:from-cyan-400 hover:to-blue-500 text-slate-950 font-bold text-sm shadow-lg shadow-cyan-500/25 transition-all transform hover:-translate-y-0.5 flex items-center justify-center gap-2"
            >
              Get Started
              <ArrowRight className="w-4 h-4" />
            </Link>

            <Link
              to="/dashboard"
              className="w-full sm:w-auto px-8 py-3.5 rounded-xl bg-slate-900/90 border border-slate-700 hover:border-cyan-500/50 hover:bg-slate-800 text-white font-semibold text-sm transition-all flex items-center justify-center gap-2 backdrop-blur-md"
            >
              <Activity className="w-4 h-4 text-cyan-400" />
              View Dashboard
            </Link>
          </div>

          {/* Live System Architecture Quick Spec Box */}
          <div className="max-w-4xl mx-auto rounded-2xl border border-slate-800 bg-slate-950/80 p-4 sm:p-6 shadow-2xl backdrop-blur-xl text-left font-mono text-xs text-slate-300">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3 mb-4">
              <div className="flex items-center gap-2">
                <div className="w-3 h-3 rounded-full bg-red-500/80" />
                <div className="w-3 h-3 rounded-full bg-amber-500/80" />
                <div className="w-3 h-3 rounded-full bg-emerald-500/80" />
                <span className="ml-2 text-slate-400 font-sans text-xs font-semibold">threatview-platform-status.sh</span>
              </div>
              <div className="flex items-center gap-2 text-cyan-400 text-[11px]">
                <Server className="w-3.5 h-3.5" />
                <span>FastAPI + PostgreSQL + Vite</span>
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <div className="p-3 rounded bg-slate-900/90 border border-slate-800">
                <span className="text-slate-400 block text-[10px] uppercase">API Endpoint Status</span>
                <span className="text-emerald-400 font-bold flex items-center gap-1.5 mt-1">
                  <CheckCircle2 className="w-3.5 h-3.5" />
                  {loading ? 'Checking...' : health.api === 'healthy' ? 'GET /api/health (200 OK)' : 'GET /api/health (Standby)'}
                </span>
              </div>

              <div className="p-3 rounded bg-slate-900/90 border border-slate-800">
                <span className="text-slate-400 block text-[10px] uppercase">Database Target</span>
                <span className="text-cyan-400 font-bold flex items-center gap-1.5 mt-1">
                  <Lock className="w-3.5 h-3.5" />
                  PostgreSQL (threatview)
                </span>
              </div>

              <div className="p-3 rounded bg-slate-900/90 border border-slate-800">
                <span className="text-slate-400 block text-[10px] uppercase">Project Scope</span>
                <span className="text-purple-400 font-bold flex items-center gap-1.5 mt-1">
                  <Terminal className="w-3.5 h-3.5" />
                  Phase 0 Foundation
                </span>
              </div>
            </div>
          </div>

        </div>
      </section>

      {/* CORE PLATFORM SECTIONS (Threat Intelligence, IoC Search, Alerts, Reports) */}
      <section className="py-20 bg-[#070a12] relative">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
          
          <div className="text-center max-w-3xl mx-auto mb-16">
            <h2 className="text-xs font-mono font-bold uppercase tracking-widest text-cyan-400 mb-3">
              Threat Intelligence Capabilities
            </h2>
            <h3 className="text-3xl sm:text-4xl font-extrabold text-white">
              Built for Simplicity and Impact
            </h3>
            <p className="mt-4 text-slate-400 text-sm">
              ThreatView streamlines complex security data into clear, actionable intelligence tailored for growing businesses.
            </p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-8">
            
            {/* Section 1: Threat Intelligence */}
            <FeatureCard
              id="threat-intel"
              title="Threat Intelligence"
              subtitle="PUBLIC SOURCE AGGREGATION & NORMALIZATION"
              description="Continuous aggregation from public feeds, OSINT databases, and global vulnerability trackers. ThreatView standardizes incoming indicators into structured, usable data formats."
              icon={ShieldAlert}
              accentColor="cyan"
              statusTag="Core Module"
              highlights={[
                'Multi-source OSINT & public threat feed collection',
                'Automatic deduplication and schema normalization',
                'Contextual scoring tuned for SMB exposure',
                'Real-time STIX/TAXII feed parsing capability'
              ]}
            />

            {/* Section 2: IoC Search */}
            <FeatureCard
              id="ioc-search"
              title="IoC Search"
              subtitle="FAST INDICATOR OF COMPROMISE LOOKUP"
              description="Search any IP address, domain, file hash, or URL to instantly retrieve risk scores, threat categories, historical sightings, and related infrastructure analysis."
              icon={Search}
              accentColor="blue"
              statusTag="Core Module"
              highlights={[
                'Instant lookup across IPs, Domains, and SHA256 Hashes',
                'Unified threat confidence rating (0 - 100)',
                'Historical first-seen / last-seen telemetry',
                'Exportable indicator lists for firewall integration'
              ]}
            />

            {/* Section 3: Alerts */}
            <FeatureCard
              id="alerts"
              title="Alerts"
              subtitle="NOISE-FREE ACTIONABLE NOTIFICATIONS"
              description="Eliminate alert fatigue. Receive high-fidelity alerts prioritized by severity, so your team can focus on threats that matter without needing a 24/7 SOC."
              icon={BellRing}
              accentColor="purple"
              statusTag="Core Module"
              highlights={[
                'Threshold-based notification rules for high-risk IoCs',
                'Webhook and Slack / Email integration ready',
                'Contextual remediation recommendations',
                'Reduced false-positives via risk weighting'
              ]}
            />

            {/* Section 4: Reports */}
            <FeatureCard
              id="reports"
              title="Reports"
              subtitle="EXECUTIVE & COMPLIANCE INTELLIGENCE"
              description="Generate concise threat intelligence summaries, compliance audit logs, and trend reports tailored for non-technical stakeholders and executive leadership."
              icon={FileText}
              accentColor="emerald"
              statusTag="Core Module"
              highlights={[
                'One-click PDF / CSV executive threat summaries',
                'SMB vulnerability trend analysis',
                'Compliance-ready audit records',
                'Scheduled weekly intelligence briefs'
              ]}
            />

          </div>
        </div>
      </section>

      {/* REAL-DATA IOC SEARCH CALLOUT SECTION */}
      <section className="py-16 border-t border-slate-800/80 bg-gradient-to-b from-[#070a12] via-[#0b101e] to-[#070a12] relative">
        <div className="max-w-5xl mx-auto px-4 sm:px-6 lg:px-8 text-center space-y-6">
          <div className="inline-flex items-center gap-2 text-xs font-mono text-cyan-400">
            <Zap className="w-3.5 h-3.5" />
            <span>Verified Threat Intelligence Only</span>
          </div>
          <h2 className="text-2xl sm:text-3xl font-bold text-white">
            Query Live AlienVault OTX &amp; PhishTank Feeds
          </h2>
          <p className="text-sm text-slate-400 max-w-2xl mx-auto">
            All ThreatView lookups execute directly against authenticated real-world indicators stored in the ThreatView database—zero synthetic placeholders or simulated scores.
          </p>
          <div className="pt-2">
            <Link
              to="/search"
              className="inline-flex items-center gap-2 px-6 py-3 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-sm transition-all"
            >
              <Search className="w-4 h-4" />
              <span>Open Live IoC Search</span>
              <ArrowRight className="w-4 h-4" />
            </Link>
          </div>
        </div>
      </section>

      {/* PHASE 0 FOOTER CTA CALLOUT */}
      <section className="py-16 bg-[#070a12] border-t border-slate-800/80 text-center">
        <div className="max-w-4xl mx-auto px-4">
          <div className="p-8 sm:p-12 rounded-3xl bg-gradient-to-r from-slate-900 via-slate-900 to-[#0c1424] border border-cyan-500/20 shadow-2xl relative overflow-hidden">
            <div className="absolute top-0 right-0 w-64 h-64 bg-cyan-500/10 blur-3xl pointer-events-none" />
            
            <h2 className="text-2xl sm:text-3xl font-extrabold text-white mb-4">
              Ready to Explore ThreatView Baseline?
            </h2>
            <p className="text-slate-400 text-sm max-w-xl mx-auto mb-8">
              Phase 0 establishes backend REST services, database connectivity, and modular frontend components. Launch the dashboard preview to inspect status.
            </p>

            <div className="flex flex-col sm:flex-row items-center justify-center gap-4">
              <Link
                to="/dashboard"
                className="w-full sm:w-auto px-6 py-3 rounded-xl bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-sm transition-all shadow-lg shadow-cyan-500/20"
              >
                Go to Dashboard
              </Link>
              <Link
                to="/register"
                className="w-full sm:w-auto px-6 py-3 rounded-xl bg-slate-800 hover:bg-slate-700 text-white font-medium text-sm transition-all border border-slate-700"
              >
                Create Account Stub
              </Link>
            </div>
          </div>
        </div>
      </section>

    </div>
  );
};
