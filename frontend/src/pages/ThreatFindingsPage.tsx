import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  ShieldAlert,
  Search,
  RefreshCw,
  ChevronDown,
  ChevronUp,
  Cpu,
  CheckCircle2,
  Terminal,
  Layers,
  Activity,
  Zap,
  Target,
  FileSearch,
  Play,
  ArrowRight,
} from 'lucide-react';
import { api } from '../services/api';
import type { Investigation, ThreatItem, ThreatSummaryResponse } from '../types';
import type { PageId } from '../components/Sidebar';

interface ThreatFindingsPageProps {
  investigation: Investigation | null;
  onNavigate: (page: PageId) => void;
}

export const ThreatFindingsPage: React.FC<ThreatFindingsPageProps> = ({
  investigation,
  onNavigate,
}) => {
  const [threats, setThreats] = useState<ThreatItem[]>([]);
  const [summary, setSummary] = useState<ThreatSummaryResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [evaluating, setEvaluating] = useState(false);

  // Filters & Search
  const [severityFilter, setSeverityFilter] = useState('');
  const [categoryFilter, setCategoryFilter] = useState('');
  const [selectedPid, setSelectedPid] = useState<number | null>(null);
  const [search, setSearch] = useState('');
  const [sortBy, setSortBy] = useState<'risk' | 'severity' | 'name'>('risk');
  const [expandedId, setExpandedId] = useState<number | null>(null);

  const fetchThreatsData = async () => {
    if (!investigation) return;
    try {
      setLoading(true);
      const [threatsRes, summaryRes] = await Promise.all([
        api.getThreats(investigation.id, {
          severity: severityFilter || undefined,
          category: categoryFilter || undefined,
          pid: selectedPid || undefined,
          search: search || undefined,
        }),
        api.getThreatsSummary(investigation.id).catch(() => null),
      ]);

      let items = threatsRes.threats || [];
      // Client-side sort
      if (sortBy === 'risk') {
        items.sort((a, b) => (b.risk_score || 0) - (a.risk_score || 0));
      } else if (sortBy === 'severity') {
        const order: Record<string, number> = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, INFO: 0 };
        items.sort((a, b) => (order[b.severity] || 0) - (order[a.severity] || 0));
      } else if (sortBy === 'name') {
        items.sort((a, b) => (a.title || '').localeCompare(b.title || ''));
      }

      setThreats(items);
      if (summaryRes) setSummary(summaryRes);

      if (items.length > 0 && expandedId === null) {
        setExpandedId(items[0].id);
      }
    } catch (err) {
      console.error('Failed to fetch threat findings:', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchThreatsData();
  }, [investigation?.id, severityFilter, categoryFilter, selectedPid, sortBy]);

  const handleSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    fetchThreatsData();
  };

  const handleRunDetection = async () => {
    if (!investigation) return;
    try {
      setEvaluating(true);
      await api.triggerThreatDetection(investigation.id);
      await fetchThreatsData();
    } catch (err: any) {
      alert(`Detection engine error: ${err?.response?.data?.detail || err.message}`);
    } finally {
      setEvaluating(false);
    }
  };

  const toggleExpand = (id: number) => {
    setExpandedId(expandedId === id ? null : id);
  };

  const getSeverityBadge = (sev: string) => {
    switch (sev) {
      case 'CRITICAL':
        return 'bg-rose-100 text-rose-800 border-rose-300 font-bold';
      case 'HIGH':
        return 'bg-orange-100 text-orange-800 border-orange-300 font-bold';
      case 'MEDIUM':
        return 'bg-amber-100 text-amber-800 border-amber-300 font-bold';
      case 'LOW':
      default:
        return 'bg-emerald-100 text-emerald-800 border-emerald-300 font-bold';
    }
  };

  const getRiskScoreColor = (score: number) => {
    if (score >= 80) return 'text-rose-700 border-rose-300 bg-rose-50 shadow-2xs';
    if (score >= 60) return 'text-orange-700 border-orange-300 bg-orange-50 shadow-2xs';
    if (score >= 40) return 'text-amber-800 border-amber-300 bg-amber-50 shadow-2xs';
    if (score >= 20) return 'text-sky-800 border-sky-300 bg-sky-50 shadow-2xs';
    return 'text-emerald-700 border-emerald-300 bg-emerald-50 shadow-2xs';
  };

  if (!investigation) {
    return (
      <div className="bg-white border border-slate-200 shadow-xs p-12 rounded-xl text-center space-y-4">
        <AlertTriangle className="w-12 h-12 text-slate-400 mx-auto" />
        <h2 className="text-lg font-bold text-slate-900">No Active Investigation Loaded</h2>
        <p className="text-xs text-slate-500 font-mono">
          Select an investigation to inspect forensic threat detections.
        </p>
        <button
          onClick={() => onNavigate('dashboard')}
          className="px-4 py-2 rounded-lg bg-slate-100 border border-slate-300 text-slate-700 hover:text-slate-900 text-xs font-mono font-medium shadow-2xs cursor-pointer"
        >
          &larr; Back to Dashboard
        </button>
      </div>
    );
  }

  const investigationRiskScore = summary?.risk_score ?? investigation.risk_score ?? 0;
  const investigationRiskLevel = summary?.risk_level ?? investigation.risk_level ?? 'MINIMAL';

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-3 border-b border-slate-200">
        <div>
          <h1 className="text-2xl font-display font-extrabold text-slate-900 tracking-tight flex items-center space-x-3">
            <AlertTriangle className="w-6 h-6 text-rose-600" />
            <span>Explainable Threat Detections & MITRE ATT&CK</span>
          </h1>
          <p className="text-sm text-slate-600 mt-1 font-mono">
            Case: <span className="text-cyan-700 font-semibold">{investigation.case_name}</span> ({investigation.case_id})
          </p>
        </div>

        <div className="flex items-center space-x-3">
          <button
            onClick={handleRunDetection}
            disabled={evaluating || loading}
            className="flex items-center space-x-2 px-3.5 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-700 text-white font-semibold text-xs font-mono tracking-wider uppercase transition-all shadow-sm hover:shadow-md cursor-pointer"
            title="Re-run explainable detection heuristics over all extracted artifacts"
          >
            <Zap className={`w-3.5 h-3.5 ${evaluating ? 'animate-spin text-white' : ''}`} />
            <span>{evaluating ? 'EVALUATING...' : 'RE-RUN ENGINE'}</span>
          </button>

          <button
            onClick={fetchThreatsData}
            disabled={loading}
            className="flex items-center space-x-1.5 px-3 py-2 rounded-lg bg-white border border-slate-300 text-slate-700 hover:text-slate-900 hover:bg-slate-50 text-xs font-mono font-medium shadow-xs cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin text-cyan-600' : ''}`} />
            <span>SYNC</span>
          </button>
        </div>
      </div>

      {/* Investigation Risk Score & Metrics Banner */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        {/* Risk Score Widget */}
        <div className="bg-white border border-slate-200 shadow-xs p-4 rounded-xl flex items-center space-x-4">
          <div className={`w-16 h-16 rounded-xl border flex flex-col items-center justify-center font-mono ${getRiskScoreColor(investigationRiskScore)}`}>
            <span className="text-xl font-extrabold">{investigationRiskScore}</span>
            <span className="text-[9px] uppercase font-bold tracking-tight">/ 100</span>
          </div>
          <div>
            <span className="text-[11px] text-slate-500 font-mono block font-semibold">INVESTIGATION RISK</span>
            <span className="text-base font-bold text-slate-900 tracking-wide block">
              {investigationRiskLevel} RISK
            </span>
            <span className="text-[10px] text-slate-500 font-mono">Weighted Multi-Vector Index</span>
          </div>
        </div>

        {/* Severity Metrics */}
        <div className="bg-white border border-slate-200 shadow-xs p-4 rounded-xl col-span-1 md:col-span-2">
          <span className="text-[11px] text-slate-500 font-mono block mb-2 font-semibold">DETECTION SEVERITY PROFILE</span>
          <div className="grid grid-cols-4 gap-2 text-center font-mono">
            <div className="p-2 rounded bg-rose-50 border border-rose-200">
              <span className="text-xs text-rose-700 font-bold block">{summary?.severity_breakdown?.CRITICAL ?? 0}</span>
              <span className="text-[9px] text-slate-600 font-medium">CRITICAL</span>
            </div>
            <div className="p-2 rounded bg-orange-50 border border-orange-200">
              <span className="text-xs text-orange-700 font-bold block">{summary?.severity_breakdown?.HIGH ?? 0}</span>
              <span className="text-[9px] text-slate-600 font-medium">HIGH</span>
            </div>
            <div className="p-2 rounded bg-amber-50 border border-amber-200">
              <span className="text-xs text-amber-800 font-bold block">{summary?.severity_breakdown?.MEDIUM ?? 0}</span>
              <span className="text-[9px] text-slate-600 font-medium">MEDIUM</span>
            </div>
            <div className="p-2 rounded bg-emerald-50 border border-emerald-200">
              <span className="text-xs text-emerald-700 font-bold block">{summary?.severity_breakdown?.LOW ?? 0}</span>
              <span className="text-[9px] text-slate-600 font-medium">LOW</span>
            </div>
          </div>
        </div>

        {/* Top Affected Process Filter */}
        <div className="bg-white border border-slate-200 shadow-xs p-4 rounded-xl flex flex-col justify-between">
          <div className="flex justify-between items-center text-[11px] font-mono text-slate-500 font-semibold">
            <span>AFFECTED PROCESSES</span>
            {selectedPid && (
              <button
                onClick={() => setSelectedPid(null)}
                className="text-cyan-400 hover:underline text-[10px]"
              >
                Clear PID [{selectedPid}]
              </button>
            )}
          </div>
          <div className="flex flex-wrap gap-1.5 mt-2 max-h-16 overflow-y-auto">
            {summary?.top_affected_processes && summary.top_affected_processes.length > 0 ? (
              summary.top_affected_processes.map((p) => (
                <button
                  key={p.pid}
                  onClick={() => setSelectedPid(selectedPid === p.pid ? null : p.pid)}
                  className={`px-2 py-0.5 rounded text-[10px] font-mono transition-all border ${
                    selectedPid === p.pid
                      ? 'bg-cyan-600 text-white border-cyan-400'
                      : 'bg-slate-100 text-slate-700 border-slate-300 hover:border-cyan-500 hover:bg-slate-200'
                  }`}
                >
                  {p.process_name} ({p.pid})
                </button>
              ))
            ) : (
              <span className="text-[11px] text-slate-500 font-mono">No affected processes</span>
            )}
          </div>
        </div>
      </div>

      {/* Explanations Callout for Academic Defense */}
      <div className="bg-cyan-50 border border-cyan-200 p-4 rounded-xl flex items-start space-x-3 text-xs shadow-sm">
        <Layers className="w-5 h-5 text-cyan-700 shrink-0 mt-0.5" />
        <div>
          <span className="font-bold text-cyan-900 uppercase tracking-wider font-mono">
            Explainable Forensic Rule Methodology:
          </span>
          <p className="text-slate-700 mt-0.5">
            Unlike opaque deep neural networks, MemoryGuard utilizes transparent heuristics grounded in MITRE ATT&CK tactics, 
            verifiable memory structures, and OS kernel telemetry. Every flag includes the exact anomalous evidence and recommended investigator action.
          </p>
        </div>
      </div>

      {/* Filter & Search Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-3 bg-white p-3 rounded-xl border border-slate-200 shadow-sm">
        <div className="flex flex-wrap items-center gap-2">
          {/* Severity Filter */}
          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="px-3 py-1.5 rounded-lg bg-white border border-slate-300 text-slate-900 text-xs font-mono font-medium focus:outline-none focus:border-cyan-600"
          >
            <option value="">ALL SEVERITIES</option>
            <option value="CRITICAL">CRITICAL ONLY</option>
            <option value="HIGH">HIGH ONLY</option>
            <option value="MEDIUM">MEDIUM ONLY</option>
            <option value="LOW">LOW ONLY</option>
          </select>

          {/* Category Filter */}
          <select
            value={categoryFilter}
            onChange={(e) => setCategoryFilter(e.target.value)}
            className="px-3 py-1.5 rounded-lg bg-white border border-slate-300 text-slate-900 text-xs font-mono font-medium focus:outline-none focus:border-cyan-600"
          >
            <option value="">ALL CATEGORIES</option>
            <option value="Process Execution">Process Execution</option>
            <option value="Defense Evasion">Defense Evasion</option>
            <option value="Command and Control">Command & Control</option>
            <option value="Process Injection">Process Injection</option>
            <option value="Rootkit / Stealth">Rootkit / Stealth (DKOM)</option>
            <option value="Credential Access">Credential Access</option>
            <option value="Discovery">Discovery & Recon</option>
            <option value="Impact">Impact / Ransomware</option>
            <option value="Correlated Multi-Vector Attack">Correlated Multi-Vector</option>
          </select>

          {/* Sort By */}
          <select
            value={sortBy}
            onChange={(e: any) => setSortBy(e.target.value)}
            className="px-3 py-1.5 rounded-lg bg-white border border-slate-300 text-slate-900 text-xs font-mono font-medium focus:outline-none focus:border-cyan-600"
          >
            <option value="risk">SORT: RISK SCORE</option>
            <option value="severity">SORT: SEVERITY</option>
            <option value="name">SORT: TITLE</option>
          </select>
        </div>

        {/* Search */}
        <form onSubmit={handleSearchSubmit} className="flex items-center space-x-2">
          <div className="relative">
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search threat, PID, MITRE..."
              className="w-56 px-3 py-1.5 pl-8 rounded-lg bg-white border border-slate-300 text-slate-900 text-xs font-mono font-medium placeholder:text-slate-400 focus:outline-none focus:border-cyan-600"
            />
            <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-2" />
          </div>
          <button
            type="submit"
            className="px-3 py-1.5 rounded-lg bg-slate-800 border border-slate-700 text-white hover:bg-slate-900 text-xs font-mono font-semibold"
          >
            FIND
          </button>
        </form>
      </div>

      {/* Findings List */}
      <div className="space-y-4">
        {threats.length > 0 ? (
          threats.map((threat) => {
            const isExpanded = expandedId === threat.id;

            return (
              <div
                key={threat.id}
                className={`cyber-card rounded-xl overflow-hidden transition-all border ${
                  threat.is_correlated
                    ? 'border-purple-400 bg-purple-50/40 shadow-sm'
                    : 'border-slate-200 hover:border-cyan-500/60 bg-white shadow-sm'
                }`}
              >
                {/* Header Row */}
                <div
                  onClick={() => toggleExpand(threat.id)}
                  className="p-4 sm:p-5 flex items-start justify-between cursor-pointer bg-white hover:bg-slate-50 transition-colors"
                >
                  <div className="space-y-1.5 pr-4">
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className={`px-2.5 py-0.5 rounded-full text-[10px] font-mono font-bold border ${getSeverityBadge(
                          threat.severity
                        )}`}
                      >
                        {threat.severity}
                      </span>

                      {threat.risk_score !== undefined && (
                        <span className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold border ${getRiskScoreColor(threat.risk_score)}`}>
                          Risk: {threat.risk_score}/100
                        </span>
                      )}

                      <span className="text-xs font-mono text-cyan-700 font-bold">
                        {threat.rule_id}
                      </span>

                      {threat.category && (
                        <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-slate-100 border border-slate-200 text-slate-700 font-semibold">
                          {threat.category}
                        </span>
                      )}

                      {threat.mitre_technique && (
                        <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-slate-100 border border-slate-300 text-slate-800 font-bold">
                          {threat.mitre_technique}
                        </span>
                      )}

                      {threat.is_correlated && (
                        <span className="text-[9px] font-mono px-2 py-0.5 rounded bg-purple-100 border border-purple-300 text-purple-800 font-bold uppercase">
                          Correlated Multi-Vector
                        </span>
                      )}
                    </div>

                    <h3 className="text-base font-bold text-slate-900 tracking-wide">
                      {threat.title}
                    </h3>

                    {threat.process_name && (
                      <div className="text-xs font-mono text-slate-600 flex items-center space-x-2">
                        <span>AFFECTED TARGET:</span>
                        <span className="text-cyan-800 font-bold">{threat.process_name}</span>
                        {threat.pid && <span>(PID: {threat.pid})</span>}
                        {threat.related_network && (
                          <span className="text-slate-500 font-mono">• Remote: {threat.related_network}</span>
                        )}
                      </div>
                    )}
                  </div>

                  <button className="text-slate-500 hover:text-slate-900 shrink-0 mt-1">
                    {isExpanded ? <ChevronUp className="w-5 h-5" /> : <ChevronDown className="w-5 h-5" />}
                  </button>
                </div>

                {/* Expanded Details Body */}
                {isExpanded && (
                  <div className="p-5 border-t border-slate-200 bg-slate-50/70 space-y-4 text-xs font-mono">
                    {/* Explanation */}
                    <div>
                      <span className="text-[11px] uppercase tracking-wider text-slate-600 font-bold block mb-1">
                        Forensic Rationale / Explanation:
                      </span>
                      <p className="text-slate-800 font-sans text-sm leading-relaxed bg-white p-3.5 rounded-lg border border-slate-200 shadow-sm">
                        {threat.explanation || threat.description}
                      </p>
                    </div>

                    {/* Evidence Snippet */}
                    {(threat.evidence || threat.data) && (
                      <div>
                        <span className="text-[11px] uppercase tracking-wider text-slate-600 font-bold block mb-1">
                          Extracted Memory Evidence Artifact:
                        </span>
                        <pre className="p-3.5 rounded-lg bg-slate-900 border border-slate-800 text-cyan-300 text-[11px] overflow-x-auto whitespace-pre-wrap break-all max-h-60 overflow-y-auto">
                          {JSON.stringify(threat.evidence || threat.data, null, 2)}
                        </pre>
                      </div>
                    )}

                    {/* Recommendation */}
                    {threat.recommendation && (
                      <div className="p-3.5 rounded-lg bg-emerald-50 border border-emerald-300 text-emerald-900 space-y-1 shadow-sm">
                        <span className="font-bold flex items-center space-x-1.5 text-emerald-800">
                          <CheckCircle2 className="w-4 h-4" />
                          <span>Investigator Action Plan:</span>
                        </span>
                        <p className="font-sans text-xs text-slate-800">
                          {threat.recommendation}
                        </p>
                      </div>
                    )}

                    {/* Quick Jump Links */}
                    <div className="pt-2 flex items-center space-x-3 border-t border-slate-200">
                      {threat.pid && (
                        <button
                          onClick={() => onNavigate('processes')}
                          className="flex items-center space-x-1 text-cyan-700 hover:text-cyan-900 font-bold text-[11px]"
                        >
                          <span>Inspect Process (PID {threat.pid}) in Process Module</span>
                          <ArrowRight className="w-3.5 h-3.5" />
                        </button>
                      )}
                      {threat.related_network && (
                        <button
                          onClick={() => onNavigate('network')}
                          className="flex items-center space-x-1 text-blue-700 hover:text-blue-900 font-bold text-[11px]"
                        >
                          <span>Inspect Network Socket in Network Module</span>
                          <ArrowRight className="w-3.5 h-3.5" />
                        </button>
                      )}
                    </div>
                  </div>
                )}
              </div>
            );
          })
        ) : (
          <div className="cyber-card p-12 rounded-xl text-center space-y-3 bg-white border border-slate-200 shadow-sm">
            <CheckCircle2 className="w-10 h-10 text-emerald-600 mx-auto" />
            <h3 className="text-base font-bold text-slate-900">No Threat Flags Active</h3>
            <p className="text-xs text-slate-600 font-mono max-w-md mx-auto">
              {loading
                ? 'Evaluating detection heuristics against memory artifacts...'
                : 'Zero threats detected matching the selected criteria. If analysis just finished, click "RE-RUN ENGINE" to evaluate.'}
            </p>
          </div>
        )}
      </div>
    </div>
  );
};
