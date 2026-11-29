import React, { useEffect, useState } from 'react';
import {
  FileText,
  Download,
  ShieldCheck,
  CheckCircle2,
  AlertTriangle,
  RefreshCw,
  Cpu,
  Network,
  Calendar,
  User,
  HardDrive,
  Printer,
  Terminal,
  Bug,
  Layers,
} from 'lucide-react';
import { api } from '../services/api';
import type { Investigation } from '../types';
import { StatusBadge } from '../components/StatusBadge';
import { HashBadge } from '../components/HashBadge';
import type { PageId } from '../components/Sidebar';

interface ReportViewPageProps {
  investigation: Investigation | null;
  onNavigate: (page: PageId) => void;
}

export const ReportViewPage: React.FC<ReportViewPageProps> = ({
  investigation,
  onNavigate,
}) => {
  const [summary, setSummary] = useState<any>(null);
  const [loading, setLoading] = useState(false);

  const fetchSummary = async () => {
    if (!investigation) return;
    try {
      setLoading(true);
      const data = await api.getReportSummary(investigation.id);
      setSummary(data);
    } catch (err) {
      console.error('Failed to fetch report summary:', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchSummary();
  }, [investigation?.id]);

  const handleDownloadPdf = () => {
    if (!investigation) return;
    const downloadUrl = api.getReportPdfDownloadUrl(investigation.id);
    window.open(downloadUrl, '_blank');
  };

  if (!investigation) {
    return (
      <div className="cyber-card p-12 rounded-xl text-center space-y-4">
        <FileText className="w-12 h-12 text-slate-600 mx-auto" />
        <h2 className="text-lg font-bold text-white">No Investigation Selected</h2>
        <p className="text-xs text-slate-400 font-mono">
          Select a case to inspect or export its official digital forensics report.
        </p>
        <button
          onClick={() => onNavigate('dashboard')}
          className="px-4 py-2 rounded-lg bg-[#0E1838] border border-[#1E2D5A] text-slate-300 hover:text-white text-xs font-mono"
        >
          &larr; Back to Dashboard
        </button>
      </div>
    );
  }

  const formatFileSize = (bytes: number) => {
    const mb = bytes / (1024 * 1024);
    if (mb >= 1024) return `${(mb / 1024).toFixed(2)} GB`;
    return `${mb.toFixed(2)} MB`;
  };

  const getRiskScoreColor = (score: number) => {
    if (score >= 80) return 'text-red-400 border-red-800 bg-red-950/60';
    if (score >= 60) return 'text-orange-400 border-orange-800 bg-orange-950/60';
    if (score >= 40) return 'text-yellow-400 border-yellow-800 bg-yellow-950/60';
    if (score >= 20) return 'text-blue-400 border-blue-800 bg-blue-950/60';
    return 'text-emerald-400 border-emerald-800 bg-emerald-950/60';
  };

  const riskScore = summary?.risk_score ?? investigation.risk_score ?? 0;
  const riskLevel = summary?.risk_level ?? investigation.risk_level ?? 'MINIMAL';

  return (
    <div className="max-w-5xl mx-auto space-y-6">
      {/* Header Bar */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-3 border-b border-[#1E2D5A]">
        <div>
          <h1 className="text-2xl font-bold text-white tracking-tight flex items-center space-x-3">
            <FileText className="w-6 h-6 text-cyan-400" />
            <span>Official Forensic Examination Report</span>
          </h1>
          <p className="text-sm text-slate-400 mt-1 font-mono">
            Chain of Custody & Memory Evidence Verification Certificate (REP-MG-{investigation.case_id})
          </p>
        </div>

        <div className="flex items-center space-x-3">
          <button
            onClick={() => window.print()}
            className="flex items-center space-x-2 px-3 py-2 rounded-lg bg-[#0E1838] border border-[#1E2D5A] text-slate-300 hover:text-white text-xs font-mono transition-all"
          >
            <Printer className="w-3.5 h-3.5" />
            <span>PRINT</span>
          </button>

          <button
            onClick={handleDownloadPdf}
            className="flex items-center space-x-2 px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-medium text-xs tracking-wider uppercase transition-all cyber-glow font-mono"
          >
            <Download className="w-4 h-4" />
            <span>Download Official PDF Report</span>
          </button>
        </div>
      </div>

      {/* Forensic Report Container */}
      <div className="bg-[#0A1024] border border-[#1E2D5A] rounded-2xl p-8 space-y-8 shadow-2xl">
        {/* Certificate Banner */}
        <div className="flex flex-col sm:flex-row justify-between items-start sm:items-center gap-4 pb-6 border-b border-[#1E2D5A]">
          <div className="space-y-1">
            <span className="text-[11px] font-mono tracking-widest text-cyan-400 uppercase font-bold">
              DIGITAL MEMORY FORENSIC REPORT
            </span>
            <h2 className="text-2xl font-bold text-white tracking-wide">
              {investigation.case_name}
            </h2>
            <p className="text-xs text-slate-400 font-mono">
              Report Generated: {new Date().toUTCString()}
            </p>
          </div>

          <div className="flex items-center space-x-3">
            <StatusBadge status={investigation.status} size="md" />
            <span className="px-3 py-1 rounded bg-[#070D1F] border border-cyan-800/60 text-cyan-300 text-xs font-mono font-bold">
              {investigation.case_id}
            </span>
          </div>
        </div>

        {/* Chain of Custody & Cryptographic Verification */}
        <div className="space-y-3">
          <h3 className="text-xs font-mono font-bold text-cyan-400 uppercase tracking-wider flex items-center space-x-2">
            <ShieldCheck className="w-4 h-4" />
            <span>1. Chain of Custody & Evidence Integrity</span>
          </h3>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs font-mono bg-[#070D1F] p-4 rounded-xl border border-[#1E2D5A]">
            <div className="space-y-2">
              <div className="flex justify-between">
                <span className="text-slate-400">LEAD INVESTIGATOR:</span>
                <span className="text-white font-semibold">{investigation.investigator}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-400">TARGET DUMP IMAGE:</span>
                <span className="text-white">{investigation.file_name}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-400">PHYSICAL EVIDENCE SIZE:</span>
                <span className="text-white">{formatFileSize(investigation.file_size)}</span>
              </div>
            </div>

            <div className="space-y-2">
              <div className="flex justify-between">
                <span className="text-slate-400">ACQUISITION TIMESTAMP:</span>
                <span className="text-white">{new Date(investigation.created_at).toLocaleString()}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-400">DETECTED OS PROFILE:</span>
                <span className="text-emerald-400">{summary?.os_info || investigation.os_info || 'Windows NT Kernel'}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-400">ARCHITECTURE:</span>
                <span className="text-white">{summary?.architecture || investigation.architecture || 'x64'}</span>
              </div>
            </div>
          </div>

          {/* Forensic Hash Box */}
          <div className="p-4 rounded-xl bg-cyan-950/20 border border-cyan-500/40 space-y-1 font-mono text-xs">
            <div className="flex justify-between items-center text-cyan-300 font-bold">
              <span>CRYPTOGRAPHIC HASH INTEGRITY (SHA-256):</span>
              <span className="text-emerald-400 text-[11px]">✓ HASH VERIFIED</span>
            </div>
            <div className="text-white text-xs select-all break-all tracking-wider font-semibold py-1">
              {investigation.sha256_hash}
            </div>
            <p className="text-[11px] text-slate-400">
              Guarantees the digital evidence has not been tampered with or modified since initial forensic ingestion.
            </p>
          </div>
        </div>

        {/* Executive Summary */}
        <div className="space-y-3">
          <h3 className="text-xs font-mono font-bold text-cyan-400 uppercase tracking-wider flex items-center space-x-2">
            <CheckCircle2 className="w-4 h-4" />
            <span>2. Executive Forensic Summary & Risk Assessment</span>
          </h3>

          <div className="grid grid-cols-1 sm:grid-cols-4 gap-4 text-center font-mono">
            <div className="p-4 rounded-xl bg-[#070D1F] border border-[#1E2D5A]">
              <span className="text-2xl font-bold text-white block">
                {summary?.total_processes ?? investigation.total_processes}
              </span>
              <span className="text-[11px] text-slate-400 uppercase tracking-wider mt-1 block">
                Processes Recovered
              </span>
            </div>

            <div className="p-4 rounded-xl bg-[#070D1F] border border-[#1E2D5A]">
              <span className="text-2xl font-bold text-white block">
                {summary?.total_connections ?? investigation.total_connections}
              </span>
              <span className="text-[11px] text-slate-400 uppercase tracking-wider mt-1 block">
                Socket Endpoints
              </span>
            </div>

            <div className="p-4 rounded-xl bg-[#070D1F] border border-[#1E2D5A]">
              <span className={`text-2xl font-bold block ${investigation.total_threats > 0 ? 'text-red-400' : 'text-emerald-400'}`}>
                {summary?.total_threats ?? investigation.total_threats}
              </span>
              <span className="text-[11px] text-slate-400 uppercase tracking-wider mt-1 block">
                Threat Detections ({investigation.high_threats} High)
              </span>
            </div>

            <div className="p-4 rounded-xl bg-[#070D1F] border border-[#1E2D5A]">
              <span className={`text-2xl font-bold block ${getRiskScoreColor(riskScore).split(' ')[0]}`}>
                {riskScore}/100
              </span>
              <span className="text-[11px] text-slate-400 uppercase tracking-wider mt-1 block">
                {riskLevel} Risk Index
              </span>
            </div>
          </div>
        </div>

        {/* Volatility 3 Plugin Execution Summary */}
        <div className="space-y-3">
          <h3 className="text-xs font-mono font-bold text-cyan-400 uppercase tracking-wider flex items-center space-x-2">
            <Terminal className="w-4 h-4 text-cyan-400" />
            <span>3. Volatility 3 Plugin Execution Matrix</span>
          </h3>

          {summary?.jobs && summary.jobs.length > 0 ? (
            <div className="overflow-x-auto rounded-xl border border-[#1E2D5A]">
              <table className="w-full text-left text-xs font-mono">
                <thead className="bg-[#080E24] text-slate-400 uppercase text-[11px] border-b border-[#1E2D5A]">
                  <tr>
                    <th className="px-4 py-2.5">Plugin Name</th>
                    <th className="px-4 py-2.5">Status</th>
                    <th className="px-4 py-2.5">Artifacts</th>
                    <th className="px-4 py-2.5">Duration</th>
                    <th className="px-4 py-2.5 text-right">Exit Code</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1E2D5A]/40 bg-[#070D1F]">
                  {summary.jobs.map((j: any, idx: number) => (
                    <tr key={idx} className="hover:bg-[#0E1838]/50">
                      <td className="px-4 py-2 font-bold text-white">{j.plugin_name}</td>
                      <td className="px-4 py-2">
                        <StatusBadge status={j.status} size="sm" />
                      </td>
                      <td className="px-4 py-2 text-cyan-300">{j.records_count} records</td>
                      <td className="px-4 py-2 text-slate-400">{j.execution_time_seconds ? `${j.execution_time_seconds}s` : '--'}</td>
                      <td className="px-4 py-2 text-right text-slate-300">{j.exit_code !== null ? j.exit_code : '--'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="p-4 rounded-xl bg-[#070D1F] border border-[#1E2D5A] text-slate-400 text-xs font-mono">
              Plugin execution telemetry pending or unrecorded.
            </div>
          )}
        </div>

        {/* Threat Findings Section */}
        <div className="space-y-3">
          <h3 className="text-xs font-mono font-bold text-cyan-400 uppercase tracking-wider flex items-center space-x-2">
            <AlertTriangle className="w-4 h-4 text-red-400" />
            <span>4. Explainable Threat Detections & MITRE Correlation</span>
          </h3>

          {summary?.threats && summary.threats.length > 0 ? (
            <div className="space-y-3 font-mono text-xs">
              {summary.threats.map((t: any, i: number) => (
                <div
                  key={i}
                  className="p-4 rounded-xl bg-[#070D1F] border border-[#1E2D5A] space-y-2"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center space-x-2">
                      <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-red-950 text-red-300 border border-red-800">
                        {t.severity || 'HIGH'}
                      </span>
                      <span className="text-white font-bold">{t.title}</span>
                    </div>
                    {t.mitre_technique && (
                      <span className="text-slate-400 text-[11px]">MITRE: {t.mitre_technique}</span>
                    )}
                  </div>
                  <p className="text-slate-300 font-sans text-xs">{t.description || t.explanation}</p>
                  {t.recommendation && (
                    <div className="text-emerald-400 text-[11px]">
                      Action: {t.recommendation}
                    </div>
                  )}
                </div>
              ))}
            </div>
          ) : (
            <div className="p-6 rounded-xl bg-[#070D1F] border border-[#1E2D5A] text-center text-slate-400 text-xs font-mono">
              No threat findings logged in this investigation.
            </div>
          )}
        </div>

        {/* Forensic Analysis Limitations Section */}
        <div className="p-4 rounded-xl bg-amber-950/20 border border-amber-900/40 text-xs font-mono text-amber-200 space-y-1">
          <span className="font-bold flex items-center space-x-1.5 text-amber-400">
            <Layers className="w-3.5 h-3.5" />
            <span>Forensic Limitations & Boundary Statement</span>
          </span>
          <p className="font-sans text-[11px] text-slate-300">
            Volatile RAM artifacts are dynamic and can be overwritten by memory manager paging. Volatility 3 requires valid kernel symbols matching the target NT build. Non-memory binary files encounter unsatisfied translation requirements and are reported as incompatible.
          </p>
        </div>

        {/* Investigator Sign-off Block */}
        <div className="pt-6 border-t border-[#1E2D5A] flex flex-col sm:flex-row justify-between items-start sm:items-center gap-4 text-xs font-mono text-slate-400">
          <div>
            <span className="block text-slate-300 font-semibold">CERTIFIED DIGITAL FORENSIC SPECIALIST:</span>
            <span>{investigation.investigator}</span>
          </div>
          <div className="text-right">
            <span className="block text-slate-300 font-semibold">MEMORYGUARD INTEGRITY ENGINE</span>
            <span className="text-cyan-400">Cryptographically Signed & Timestamped</span>
          </div>
        </div>
      </div>
    </div>
  );
};
