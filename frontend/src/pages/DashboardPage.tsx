import React, { useEffect, useState } from 'react';
import {
  ShieldAlert,
  HardDrive,
  Cpu,
  Layers,
  ArrowRight,
  RefreshCw,
  FolderOpen,
  CheckCircle2,
  Terminal,
  Activity,
  AlertTriangle,
  FileText,
} from 'lucide-react';
import { ResponsiveContainer, BarChart, Bar, XAxis, YAxis, Tooltip, Cell } from 'recharts';
import { api } from '../services/api';
import type { DashboardMetrics, Investigation } from '../types';
import { StatusBadge } from '../components/StatusBadge';
import { HashBadge } from '../components/HashBadge';
import type { PageId } from '../components/Sidebar';

interface DashboardPageProps {
  onSelectCase: (investigation: Investigation, targetPage?: PageId) => void;
  onNavigate: (page: PageId) => void;
}

export const DashboardPage: React.FC<DashboardPageProps> = ({ onSelectCase, onNavigate }) => {
  const [metrics, setMetrics] = useState<DashboardMetrics | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const fetchMetrics = async () => {
    try {
      setLoading(true);
      setError(null);
      const data = await api.getDashboardMetrics();
      setMetrics(data);
    } catch (err: any) {
      console.error('Failed to load metrics:', err);
      setError(err?.response?.data?.detail || err.message || 'Failed to load system dashboard metrics.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchMetrics();
  }, []);

  const formatBytes = (bytes: number) => {
    if (!bytes || bytes === 0) return '0 MB';
    const mb = bytes / (1024 * 1024);
    if (mb >= 1024) {
      return `${(mb / 1024).toFixed(2)} GB`;
    }
    return `${mb.toFixed(1)} MB`;
  };

  const getSeverityBarColor = (severity: string) => {
    switch (severity) {
      case 'CRITICAL':
        return '#E11D48';
      case 'HIGH':
        return '#EA580C';
      case 'MEDIUM':
        return '#D97706';
      case 'LOW':
        return '#059669';
      default:
        return '#0284C7';
    }
  };

  const getRiskScoreColor = (score: number) => {
    if (score >= 80) return 'text-rose-700 border-rose-300 bg-rose-50 shadow-2xs';
    if (score >= 60) return 'text-orange-700 border-orange-300 bg-orange-50 shadow-2xs';
    if (score >= 40) return 'text-amber-800 border-amber-300 bg-amber-50 shadow-2xs';
    if (score >= 20) return 'text-sky-800 border-sky-300 bg-sky-50 shadow-2xs';
    return 'text-emerald-700 border-emerald-300 bg-emerald-50 shadow-2xs';
  };

  return (
    <div className="space-y-6">
      {/* Top Banner */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-3 border-b border-slate-200">
        <div>
          <h1 className="text-2xl font-display font-extrabold text-slate-900 tracking-tight flex items-center space-x-3">
            <span>Forensic Operations <span className="text-cyan-600 font-extrabold">Dashboard</span></span>
          </h1>
          <p className="text-sm text-slate-500 mt-1">
            Real-time memory acquisition metrics, threat classification and active forensic investigations.
          </p>
        </div>
        <div className="flex items-center space-x-3">
          <button
            onClick={fetchMetrics}
            disabled={loading}
            className="flex items-center space-x-2 px-3.5 py-2 rounded-lg bg-white border border-slate-300 text-slate-700 hover:text-slate-900 hover:bg-slate-50 transition-all text-xs font-mono shadow-xs font-medium cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin text-cyan-600' : ''}`} />
            <span>SYNC DATA</span>
          </button>
          <button
            onClick={() => onNavigate('new')}
            className="flex items-center space-x-2 px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-700 text-white font-semibold text-xs tracking-wider uppercase transition-all shadow-sm hover:shadow-md cursor-pointer"
          >
            <span>+ New Investigation</span>
          </button>
        </div>
      </div>

      {error && (
        <div className="p-4 rounded-xl bg-rose-50 border border-rose-200 text-rose-700 text-sm shadow-xs">
          <strong>Database Sync Error:</strong> {error}
        </div>
      )}

      {/* Metrics Cards Grid - High Legibility Light Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {/* Card 1: Total Cases */}
        <div className="p-5 rounded-xl flex flex-col justify-between bg-white border border-slate-200 hover:border-cyan-400 shadow-xs hover:shadow-sm transition-all group">
          <div className="flex items-center justify-between text-slate-500">
            <span className="text-xs font-mono uppercase tracking-wider font-semibold">Total Ingested Cases</span>
            <div className="p-2.5 rounded-xl bg-cyan-50 text-cyan-600 border border-cyan-200 group-hover:scale-110 transition-transform">
              <FolderOpen className="w-4 h-4" />
            </div>
          </div>
          <div className="mt-4">
            <div className="text-3xl font-display font-bold text-slate-900 tracking-tight">
              {loading ? '...' : metrics?.total_investigations ?? 0}
            </div>
            <div className="text-xs text-slate-500 mt-1 flex items-center space-x-1.5 font-mono">
              <span className="text-emerald-700 font-semibold">{metrics?.completed_investigations ?? 0} analyzed</span>
              <span>•</span>
              <span className="text-cyan-700 font-semibold">{metrics?.in_progress_investigations ?? 0} active</span>
              {metrics?.failed_investigations ? (
                <>
                  <span>•</span>
                  <span className="text-rose-600 font-semibold">{metrics.failed_investigations} failed</span>
                </>
              ) : null}
            </div>
          </div>
        </div>

        {/* Card 2: Threats Detected */}
        <div className="p-5 rounded-xl flex flex-col justify-between bg-white border border-slate-200 hover:border-rose-400 shadow-xs hover:shadow-sm transition-all group">
          <div className="flex items-center justify-between text-slate-500">
            <span className="text-xs font-mono uppercase tracking-wider font-semibold">Threat Detections</span>
            <div className="p-2.5 rounded-xl bg-rose-50 text-rose-600 border border-rose-200 group-hover:scale-110 transition-transform">
              <ShieldAlert className="w-4 h-4" />
            </div>
          </div>
          <div className="mt-4">
            <div className="text-3xl font-display font-bold text-rose-600 tracking-tight">
              {loading ? '...' : metrics?.total_threats_detected ?? 0}
            </div>
            <div className="text-xs text-slate-500 mt-1 font-mono">
              <span className="text-rose-600 font-semibold">{metrics?.critical_threats_detected ?? 0} Critical / High</span> alerts
            </div>
          </div>
        </div>

        {/* Card 3: Processes Analyzed */}
        <div className="p-5 rounded-xl flex flex-col justify-between bg-white border border-slate-200 hover:border-emerald-400 shadow-xs hover:shadow-sm transition-all group">
          <div className="flex items-center justify-between text-slate-500">
            <span className="text-xs font-mono uppercase tracking-wider font-semibold">Processes Extracted</span>
            <div className="p-2.5 rounded-xl bg-emerald-50 text-emerald-600 border border-emerald-200 group-hover:scale-110 transition-transform">
              <Cpu className="w-4 h-4" />
            </div>
          </div>
          <div className="mt-4">
            <div className="text-3xl font-display font-bold text-emerald-700 tracking-tight">
              {loading ? '...' : metrics?.total_processes_analyzed ?? 0}
            </div>
            <div className="text-xs text-slate-500 mt-1 font-mono">
              PsList / PsScan cross-referenced
            </div>
          </div>
        </div>

        {/* Card 4: Volume Ingested */}
        <div className="p-5 rounded-xl flex flex-col justify-between bg-white border border-slate-200 hover:border-purple-400 shadow-xs hover:shadow-sm transition-all group">
          <div className="flex items-center justify-between text-slate-500">
            <span className="text-xs font-mono uppercase tracking-wider font-semibold">Memory Evidence Ingested</span>
            <div className="p-2.5 rounded-xl bg-purple-50 text-purple-600 border border-purple-200 group-hover:scale-110 transition-transform">
              <HardDrive className="w-4 h-4" />
            </div>
          </div>
          <div className="mt-4">
            <div className="text-3xl font-display font-bold text-slate-900 tracking-tight">
              {loading ? '...' : formatBytes(metrics?.total_dump_bytes ?? 0)}
            </div>
            <div className="text-xs text-slate-500 mt-1 font-mono">
              Cryptographically sealed (SHA-256)
            </div>
          </div>
        </div>
      </div>

      {/* Middle Grid: Threat Chart & Engine Status */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Threat Severity Breakdown Chart */}
        <div className="lg:col-span-2 p-5 rounded-xl bg-white border border-slate-200 shadow-xs">
          <div className="flex items-center justify-between mb-4 pb-3 border-b border-slate-100">
            <div className="flex items-center space-x-2">
              <Layers className="w-4 h-4 text-cyan-600" />
              <h2 className="text-sm font-semibold text-slate-800 uppercase tracking-wider font-mono">
                Threat Severity Distribution (MITRE Correlated)
              </h2>
            </div>
            <span className="text-xs text-slate-500 font-mono">Explainable Engine</span>
          </div>

          <div className="h-56 w-full">
            {metrics?.threat_severity_breakdown && metrics.threat_severity_breakdown.some(b => b.count > 0) ? (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={metrics.threat_severity_breakdown} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                  <XAxis dataKey="severity" stroke="#94A3B8" fontSize={11} tickLine={false} />
                  <YAxis stroke="#94A3B8" fontSize={11} tickLine={false} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{ backgroundColor: '#FFFFFF', borderColor: '#E2E8F0', color: '#0F172A', borderRadius: '8px', boxShadow: '0 4px 6px -1px rgba(0,0,0,0.1)' }}
                    labelStyle={{ color: '#0284C7', fontWeight: 'bold' }}
                  />
                  <Bar dataKey="count" radius={[4, 4, 0, 0]}>
                    {metrics.threat_severity_breakdown.map((entry, index) => (
                      <Cell key={`cell-${index}`} fill={getSeverityBarColor(entry.severity)} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            ) : (
              <div className="h-full flex flex-col items-center justify-center text-slate-400 font-mono text-xs space-y-2">
                <CheckCircle2 className="w-8 h-8 text-slate-300" />
                <span>Zero threats active. Upload and analyze a memory dump to begin detection.</span>
              </div>
            )}
          </div>
        </div>

        {/* Engine Status & Risk Distribution Card */}
        <div className="p-5 rounded-xl flex flex-col justify-between bg-white border border-slate-200 shadow-xs">
          <div>
            <div className="flex items-center space-x-2 pb-3 mb-4 border-b border-slate-100">
              <Terminal className="w-4 h-4 text-cyan-600" />
              <h2 className="text-sm font-semibold text-slate-800 uppercase tracking-wider font-mono">
                Forensic Engine Spec
              </h2>
            </div>

            <div className="space-y-3 text-xs font-mono">
              <div className="flex justify-between items-center py-1.5 border-b border-slate-100">
                <span className="text-slate-500">ANALYSIS CORE</span>
                <span className="text-emerald-700 font-medium flex items-center space-x-1.5">
                  <span className="w-2 h-2 rounded-full bg-emerald-500 animate-pulse"></span>
                  <span>Volatility 3 Native</span>
                </span>
              </div>
              <div className="flex justify-between items-center py-1.5 border-b border-slate-100">
                <span className="text-slate-500">DATABASE</span>
                <span className="text-slate-700 font-medium">SQLite Forensic Store</span>
              </div>
              <div className="flex justify-between items-center py-1.5 border-b border-slate-100">
                <span className="text-slate-500">HASHING</span>
                <span className="text-cyan-700 font-medium">SHA-256 Streaming</span>
              </div>
              <div className="flex justify-between items-center py-1.5 border-b border-slate-100">
                <span className="text-slate-500">MAX DUMP LIMIT</span>
                <span className="text-slate-700 font-medium">10 GB</span>
              </div>

              {/* Risk Level Distribution if available */}
              {metrics?.risk_level_distribution && (
                <div className="pt-2">
                  <span className="text-slate-500 block mb-1.5 font-semibold text-[11px]">CASE RISK LEVEL PROFILE:</span>
                  <div className="grid grid-cols-3 gap-1.5 text-[10px]">
                    <div className="p-1.5 rounded-lg bg-rose-50 border border-rose-200 text-center">
                      <span className="text-rose-700 font-bold block text-sm">{metrics.risk_level_distribution.CRITICAL || 0}</span>
                      <span className="text-rose-600 font-mono">CRITICAL</span>
                    </div>
                    <div className="p-1.5 rounded-lg bg-orange-50 border border-orange-200 text-center">
                      <span className="text-orange-700 font-bold block text-sm">{metrics.risk_level_distribution.HIGH || 0}</span>
                      <span className="text-orange-600 font-mono">HIGH</span>
                    </div>
                    <div className="p-1.5 rounded-lg bg-emerald-50 border border-emerald-200 text-center">
                      <span className="text-emerald-700 font-bold block text-sm">{metrics.risk_level_distribution.MINIMAL || 0}</span>
                      <span className="text-emerald-600 font-mono">SAFE</span>
                    </div>
                  </div>
                </div>
              )}
            </div>
          </div>

          <div className="mt-4 pt-3 border-t border-slate-100 text-[11px] text-slate-400 font-mono">
            Certified for Academic Defense • Windows x86/x64
          </div>
        </div>
      </div>

      {/* Bottom Section: Recent Investigations Table */}
      <div className="rounded-xl overflow-hidden bg-white border border-slate-200 shadow-xs">
        <div className="p-5 border-b border-slate-200 flex items-center justify-between">
          <div className="flex items-center space-x-2">
            <HardDrive className="w-4 h-4 text-cyan-600" />
            <h2 className="text-sm font-semibold text-slate-800 uppercase tracking-wider font-mono">
              Recent Memory Investigations
            </h2>
          </div>
          <button
            onClick={() => onNavigate('history')}
            className="text-xs text-cyan-700 hover:text-cyan-800 flex items-center space-x-1 font-mono transition-colors font-medium cursor-pointer"
          >
            <span>VIEW ALL CASES</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono">
            <thead className="bg-slate-50 text-slate-600 uppercase text-[11px] border-b border-slate-200 font-medium">
              <tr>
                <th className="px-5 py-3.5">Case Reference</th>
                <th className="px-5 py-3.5">Case Name</th>
                <th className="px-5 py-3.5">Investigator</th>
                <th className="px-5 py-3.5">Dump File</th>
                <th className="px-5 py-3.5">SHA-256 Hash</th>
                <th className="px-5 py-3.5">Status</th>
                <th className="px-5 py-3.5">Risk Score</th>
                <th className="px-5 py-3.5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {metrics?.recent_investigations && metrics.recent_investigations.length > 0 ? (
                metrics.recent_investigations.map((inv) => {
                  const score = inv.risk_score || 0;
                  const level = inv.risk_level || 'MINIMAL';

                  return (
                    <tr
                      key={inv.id}
                      className="hover:bg-slate-50/80 transition-colors cursor-pointer group"
                      onClick={() => onSelectCase(inv, 'results')}
                    >
                      <td className="px-5 py-3.5 font-bold text-cyan-700 whitespace-nowrap">
                        {inv.case_id}
                      </td>
                      <td className="px-5 py-3.5 font-sans font-medium text-slate-900 whitespace-nowrap group-hover:text-cyan-700">
                        {inv.case_name}
                      </td>
                      <td className="px-5 py-3.5 text-slate-600 whitespace-nowrap font-sans">
                        {inv.investigator}
                      </td>
                      <td className="px-5 py-3.5 text-slate-500 whitespace-nowrap">
                        {inv.file_name} ({(inv.file_size / (1024 * 1024)).toFixed(1)} MB)
                      </td>
                      <td className="px-5 py-3.5">
                        <HashBadge hash={inv.sha256_hash} />
                      </td>
                      <td className="px-5 py-3.5 whitespace-nowrap">
                        <StatusBadge status={inv.status} size="sm" />
                      </td>
                      <td className="px-5 py-3.5 whitespace-nowrap">
                        <span className={`px-2 py-0.5 rounded text-[10px] font-bold border ${getRiskScoreColor(score)}`}>
                          {score}/100 {level}
                        </span>
                      </td>
                      <td className="px-5 py-3.5 text-right whitespace-nowrap">
                        <div className="flex items-center justify-end space-x-1.5">
                          <button
                            onClick={(e) => {
                              e.stopPropagation();
                              onSelectCase(inv, 'results');
                            }}
                            className="px-3 py-1.5 rounded-lg bg-slate-100 hover:bg-cyan-600 hover:text-white text-slate-700 border border-slate-200 hover:border-cyan-600 text-[11px] font-semibold transition-all shadow-2xs"
                          >
                            Inspect &rarr;
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })
              ) : (
                <tr>
                  <td colSpan={8} className="px-5 py-8 text-center text-slate-400 font-mono text-xs">
                    No investigations found in database. Ingest your first Windows RAM dump to begin forensics.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
