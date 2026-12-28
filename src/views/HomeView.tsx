import { ArrowRight, GitBranch, Layers, ShieldCheck, Workflow } from 'lucide-react';
import { NavSection } from '../types/adm';
import { EditableSvgStudio } from '../components/EditableSvgStudio';

interface HomeViewProps {
  onNavigate: (section: NavSection) => void;
}

const STRATEGIES = [
  { name: 'LURE', purpose: 'Introduce attractive synthetic watermarked documents or resources to observe suspicious exploration.' },
  { name: 'DELAY', purpose: 'Slow a simulated interaction with a synthetic service by adjusting its response-delay property.' },
  { name: 'REDIRECT', purpose: 'Re-route a simulated session edge toward an isolated, approved decoy resource inside Graph B.' },
  { name: 'EXPAND', purpose: 'Introduce additional synthetic nodes and relationships to broaden the isolated investigation topology.' },
  { name: 'MODIFY', purpose: 'Adjust permitted metadata attributes on existing synthetic resources without affecting real systems.' },
];

const WORKFLOW_STEPS = [
  'Security Events', 'Normalization', 'Alert Correlation', 'Incident Grouping',
  'Graph A', 'Severity Assessment', 'Suspicion Engine', 'Decision Engine',
  'Safety Validation', 'Graph B', 'Transformation', 'Decoy Telemetry',
  'Updated Graph A', 'Investigation Report',
];

const ROADMAP = [
  'Wazuh endpoint monitoring',
  'Suricata network monitoring',
  'Cowrie honeypot integration',
  'Docker-based isolated decoy services',
  'External threat intelligence APIs',
  'Local AI models using Ollama',
  'Microsoft Azure or AWS deployment',
  'Enterprise RBAC and notifications',
  'GitHub Actions CI/CD pipelines',
];

export function HomeView({ onNavigate }: HomeViewProps) {
  return (
    <div className="max-w-6xl mx-auto space-y-12 pb-10">
      {/* Hero */}
      <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md p-8 lg:p-10">
        <div className="max-w-3xl space-y-5">
          <p className="text-xs font-medium text-slate-500 dark:text-slate-400">
            HORIZON 2.0 · Problem Statement #07 · Security Operations Alert Investigation Assistant
          </p>
          <h1 className="text-3xl lg:text-4xl font-bold tracking-tight text-slate-900 dark:text-slate-100 leading-tight [text-wrap:balance]">
            Adaptive Deception Mesh (ADM)
          </h1>
          <p className="text-lg font-medium text-blue-700 dark:text-blue-400">
            The first graph explains the attack. The second graph adapts to the attack.
          </p>
          <p className="text-sm leading-relaxed text-slate-600 dark:text-slate-300 max-w-2xl">
            Security Operations Centers receive fragmented alerts across authentication gateways, firewalls, APIs, endpoints, and applications. ADM pairs an explainable Security Investigation Graph (Graph A) with an isolated, dynamically evolving Adaptive Deception Graph (Graph B) inside a unified analyst console.
          </p>
          <div className="flex flex-wrap items-center gap-3 pt-2">
            <button
              type="button"
              onClick={() => onNavigate('overview')}
              className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-medium bg-blue-700 text-white rounded hover:bg-blue-800 transition-colors whitespace-nowrap shrink-0"
            >
              Launch Dashboard
              <ArrowRight className="w-4 h-4" />
            </button>
            <button
              type="button"
              onClick={() => {
                const el = document.getElementById('adm-architecture-section');
                el?.scrollIntoView({ behavior: 'smooth' });
              }}
              className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-medium border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 rounded hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
            >
              View Architecture
            </button>
            <button
              type="button"
              onClick={() => onNavigate('simulation')}
              className="inline-flex items-center gap-2 px-4 py-2.5 text-sm font-medium text-blue-700 dark:text-blue-400 hover:underline whitespace-nowrap shrink-0"
            >
              Open Simulation Lab
            </button>
          </div>
        </div>
        <div className="mt-8 pt-6 border-t border-slate-200 dark:border-slate-800 text-xs font-mono text-slate-500 dark:text-slate-400">
          Detect → Investigate → Understand → Adapt → Learn → Report
        </div>
      </section>

      {/* Problem & Solution */}
      <section className="grid grid-cols-1 md:grid-cols-2 gap-6">
        <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md p-6 space-y-3">
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">Problem Statement</h2>
          <p className="text-sm leading-relaxed text-slate-600 dark:text-slate-300">
            Analysts manually stitch together alerts from identity providers, network sensors, endpoints, and application logs. Without structured correlation and safe verification mechanisms, investigating suspicious activity is slow, error-prone, and lacks transparent confidence scoring.
          </p>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Goal: reduce investigation friction while preserving clear provenance between observed evidence and inferred conclusions.
          </p>
        </div>

        <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md p-6 space-y-3">
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">Proposed Solution</h2>
          <p className="text-sm leading-relaxed text-slate-600 dark:text-slate-300">
            ADM correlates synthetic multi-source events into Graph A for root-cause clarity, evaluates an explainable suspicion score, enforces a safety validation gate, and simulates controlled transformations on synthetic Graph B to generate labeled decoy telemetry that feeds back into Graph A.
          </p>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            All browser-side demonstrations operate strictly on synthetic graph models with zero impact on real networks.
          </p>
        </div>
      </section>

      {/* Dual-Graph Objectives */}
      <section className="grid grid-cols-1 md:grid-cols-3 gap-6">
        <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md p-6 space-y-2">
          <GitBranch className="w-5 h-5 text-blue-700 dark:text-blue-400" />
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">01. Explainable Investigation</h3>
          <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-400">
            Map events, alerts, users, devices, IPs, sessions, and resources into Graph A with separated severity, suspicion, and confidence metrics.
          </p>
        </div>
        <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md p-6 space-y-2">
          <Layers className="w-5 h-5 text-green-700 dark:text-green-400" />
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">02. Safe Synthetic Adaptation</h3>
          <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-400">
            Execute LURE, DELAY, REDIRECT, EXPAND, or MODIFY solely on isolated synthetic Graph B nodes after passing strict safety checks.
          </p>
        </div>
        <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md p-6 space-y-2">
          <ShieldCheck className="w-5 h-5 text-slate-700 dark:text-slate-300" />
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">03. Evidence-Backed Reporting</h3>
          <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-400">
            Generate structured offline template reports with zero API cost, or invoke server-side Gemini Helium when configured, and persist analyst records in Firestore.
          </p>
        </div>
      </section>

      {/* Dual-Graph Architecture (Interactive Editable SVG Layers) */}
      <section id="adm-architecture-section" className="space-y-4">
        <div className="flex flex-wrap items-end justify-between gap-2">
          <div>
            <h2 className="text-xl font-semibold text-slate-900 dark:text-slate-100">Dual-Graph Architecture</h2>
            <p className="text-sm text-slate-600 dark:text-slate-400">
              Interactive layered diagram showing how Graph A and Graph B form a closed feedback loop.
            </p>
          </div>
          <div className="flex gap-2">
            <button
              type="button"
              onClick={() => onNavigate('graph-a')}
              className="text-xs font-medium text-blue-700 dark:text-blue-400 hover:underline whitespace-nowrap"
            >
              Inspect Graph A →
            </button>
            <button
              type="button"
              onClick={() => onNavigate('deception-mesh')}
              className="text-xs font-medium text-green-700 dark:text-green-400 hover:underline whitespace-nowrap"
            >
              Inspect Graph B →
            </button>
          </div>
        </div>
        <EditableSvgStudio />
      </section>

      {/* Five Adaptive Strategies */}
      <section className="space-y-4">
        <h2 className="text-xl font-semibold text-slate-900 dark:text-slate-100">Five Adaptive Deception Strategies</h2>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-4">
          {STRATEGIES.map((s) => (
            <div key={s.name} className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md p-4 space-y-2">
              <h3 className="text-sm font-mono font-semibold text-slate-900 dark:text-slate-100">{s.name}</h3>
              <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-400">{s.purpose}</p>
            </div>
          ))}
        </div>
        <p className="text-xs text-slate-500 dark:text-slate-400">
          When evidence is insufficient, suspicion is low, confidence is inadequate, or safety validation fails, the engine outputs <strong>NO ACTION</strong>.
        </p>
      </section>

      {/* End-to-End Workflow */}
      <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md p-6 space-y-4">
        <div className="flex items-center gap-2">
          <Workflow className="w-4 h-4 text-blue-700 dark:text-blue-400" />
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">Project Pipeline Workflow</h2>
        </div>
        <div className="flex flex-wrap gap-2 text-xs font-mono">
          {WORKFLOW_STEPS.map((step, i) => (
            <span key={step} className="text-slate-700 dark:text-slate-300">
              {step}
              {i < WORKFLOW_STEPS.length - 1 && <span className="text-slate-400 ml-2">→</span>}
            </span>
          ))}
        </div>
      </section>

      {/* Technology Stack, Team & Roadmap */}
      <section className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md p-6 space-y-3">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Technology Stack</h3>
          <ul className="space-y-1.5 text-xs text-slate-600 dark:text-slate-300">
            <li><strong>Frontend:</strong> React, TypeScript, Tailwind CSS, Lucide Icons, Plotly.js, DOMPurify</li>
            <li><strong>Cloud Sync:</strong> Firebase Auth (Google Sign-In) &amp; Cloud Firestore</li>
            <li><strong>AI Reporting:</strong> Express API + Gemini Helium (optional) &amp; Offline Templates</li>
            <li><strong>Future Backend:</strong> Python, FastAPI, NetworkX, Pandas, Pydantic, SQLite</li>
          </ul>
        </div>

        <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md p-6 space-y-3">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Team Responsibilities (3 Members)</h3>
          <ul className="space-y-1.5 text-xs text-slate-600 dark:text-slate-300">
            <li><strong>Member 1 — Investigation &amp; Data:</strong> Event ingestion, normalization, correlation, severity assessment, and Graph A design.</li>
            <li><strong>Member 2 — Adaptive Deception:</strong> Suspicion scoring, decision engine, safety validation, five strategies, and Graph B transforms.</li>
            <li><strong>Member 3 — Frontend &amp; Integration:</strong> SOC console, Plotly visualizations, REST API layer, reporting, and Firestore persistence.</li>
          </ul>
        </div>

        <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-md p-6 space-y-3">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Future Enhancements (Planned)</h3>
          <ul className="space-y-1 text-xs text-slate-600 dark:text-slate-300 list-disc list-inside">
            {ROADMAP.map((item) => (
              <li key={item}>{item}</li>
            ))}
          </ul>
        </div>
      </section>
    </div>
  );
}
