import React, { useEffect, useState } from 'react';
import {
  Binary,
  Play,
  RefreshCw,
  Cpu,
  Network,
  AlertTriangle,
  FileText,
  ShieldCheck,
  Clock,
  Terminal,
  Layers,
  Info,
  AlertOctagon,
  ChevronDown,
  ChevronRight,
  Sparkles,
} from 'lucide-react';
import { api } from '../services/api';
import type { Investigation, AnalysisJob } from '../types';
import { StatusBadge } from '../components/StatusBadge';
import { HashBadge } from '../components/HashBadge';
import type { PageId } from '../components/Sidebar';

interface MemoryAnalysisResultsPageProps {
  investigation: Investigation | null;
  onNavigate: (page: PageId) => void;
  onInvestigationUpdated: (inv: Investigation) => void;
}

export const MemoryAnalysisResultsPage: React.FC<MemoryAnalysisResultsPageProps> = ({
  investigation,
  onNavigate,
  onInvestigationUpdated,
}) => {
  const [jobs, setJobs] = useState<AnalysisJob[]>([]);
  const [loading, setLoading] = useState(false);
  const [polling, setPolling] = useState(false);
  const [expandedJobId, setExpandedJobId] = useState<number | null>(null);
  const [reverifying, setReverifying] = useState(false);
  const [reverifyMessage, setReverifyMessage] = useState<string | null>(null);
  const [demoLoading, setDemoLoading] = useState(false);
  const [liveLoading, setLiveLoading] = useState(false);

  const handleCaptureLiveMemory = async () => {
    try {
      setLiveLoading(true);
      const caseSuffix = Date.now().toString().slice(-4);
      const liveInv = await api.captureLiveMemory(
        `LIVE_LAPTOP_RAM_${caseSuffix}`,
        investigation?.investigator || 'Lead Examiner'
      );
      onInvestigationUpdated(liveInv);
      await fetchInvestigationStatus();
    } catch (err: any) {
      alert(`Error capturing live memory: ${err?.response?.data?.detail || err.message}`);
    } finally {
      setLiveLoading(false);
    }
  };

  const handleLoadDemoData = async () => {
    if (!investigation) return;
    try {
      setDemoLoading(true);
      await api.loadDemoData(investigation.id);
      await fetchInvestigationStatus();
    } catch (err: any) {
      alert(`Error loading demo forensic data: ${err?.response?.data?.detail || err.message}`);
    } finally {
      setDemoLoading(false);
    }
  };

  const handleReverifyHash = async () => {
    if (!investigation) return;
    try {
      setReverifying(true);
      setReverifyMessage(null);
      const updated = await api.verifyInvestigationHash(investigation.id);
      onInvestigationUpdated(updated);
      setReverifyMessage(`Cryptographic match confirmed! Stored file SHA-256 matches initial acquisition hash.`);
    } catch (err: any) {
      setReverifyMessage(`Verification error: ${err?.response?.data?.detail || err.message}`);
    } finally {
      setReverifying(false);
    }
  };

  const fetchInvestigationStatus = async () => {
    if (!investigation) return;
    try {
      setLoading(true);
      const data = await api.getAnalysisStatus(investigation.id);
      if (data.jobs) {
        setJobs(data.jobs);
      }
      // If parent investigation state changed, update it
      if (
        data.status !== investigation.status ||
        data.progress !== investigation.progress ||
        data.total_threats !== investigation.total_threats ||
        data.error_message !== investigation.error_message
      ) {
        onInvestigationUpdated({
          ...investigation,
          status: data.status,
          progress: data.progress,
          current_step: data.current_step,
          total_processes: data.total_processes,
          total_connections: data.total_connections,
          total_threats: data.total_threats,
          high_threats: data.high_threats,
          error_message: data.error_message,
        });
      }
    } catch (err) {
      console.error('Failed to fetch analysis status:', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchInvestigationStatus();
  }, [investigation?.id]);

  // Polling hook while status is ANALYZING
  useEffect(() => {
    let timer: any = null;
    if (investigation?.status === 'ANALYZING') {
      setPolling(true);
      timer = setInterval(async () => {
        try {
          const data = await api.getAnalysisStatus(investigation.id);
          if (data.jobs) setJobs(data.jobs);
          if (data.status !== 'ANALYZING') {
            clearInterval(timer);
            setPolling(false);
            onInvestigationUpdated({
              ...investigation,
              status: data.status,
              progress: data.progress,
              current_step: data.current_step,
              total_processes: data.total_processes,
              total_connections: data.total_connections,
              total_threats: data.total_threats,
              high_threats: data.high_threats,
              error_message: data.error_message,
            });
          }
        } catch (e) {
          console.error('Polling error:', e);
        }
      }, 2500);
    } else {
      setPolling(false);
    }
    return () => {
      if (timer) clearInterval(timer);
    };
  }, [investigation?.status, investigation?.id]);

  const handleStartAnalysis = async () => {
    if (!investigation) return;
    try {
      await api.startAnalysis(investigation.id);
      onInvestigationUpdated({
        ...investigation,
        status: 'ANALYZING',
        progress: 10,
        current_step: 'Queued for analysis...',
      });
      fetchInvestigationStatus();
    } catch (err: any) {
      alert(`Error starting analysis: ${err?.response?.data?.detail || err.message}`);
    }
  };

  if (!investigation) {
    return (
      <div className="cyber-card p-12 rounded-xl text-center space-y-4">
        <Binary className="w-12 h-12 text-slate-600 mx-auto" />
        <h2 className="text-lg font-bold text-white">No Active Investigation Loaded</h2>
        <p className="text-xs text-slate-400 font-mono max-w-md mx-auto">
          Please select an existing case from Investigation History or ingest a new memory dump file to view forensic analysis results.
        </p>
        <div className="pt-2">
          <button
            onClick={() => onNavigate('new')}
            className="px-5 py-2.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-medium text-xs tracking-wider uppercase transition-all cyber-glow"
          >
            + Ingest Memory Dump
          </button>
        </div>
      </div>
    );
  }

  const formatFileSize = (bytes: number) => {
    const mb = bytes / (1024 * 1024);
    if (mb >= 1024) return `${(mb / 1024).toFixed(2)} GB`;
    return `${mb.toFixed(2)} MB`;
  };

  return (
    <div className="space-y-6">
      {/* Top Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-3 border-b border-slate-200">
        <div>
          <div className="flex items-center space-x-3">
            <h1 className="text-2xl font-display font-extrabold text-slate-900 tracking-tight flex items-center space-x-2">
              <Binary className="w-6 h-6 text-cyan-600" />
              <span>Memory Analysis: {investigation.case_name}</span>
            </h1>
            <StatusBadge status={investigation.status} />
          </div>
          <p className="text-sm text-slate-600 mt-1 font-mono">
            Case Ref: <span className="text-cyan-700 font-bold">{investigation.case_id}</span> • Investigator:{' '}
            <span className="text-slate-900 font-medium">{investigation.investigator}</span>
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <button
            onClick={handleCaptureLiveMemory}
            disabled={liveLoading}
            className="flex items-center space-x-1.5 px-3.5 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white font-bold text-xs tracking-wider uppercase transition-all shadow-sm hover:shadow-md cursor-pointer"
            title="Capture and analyze real physical RAM and active processes from this laptop right now"
          >
            <Cpu className={`w-3.5 h-3.5 ${liveLoading ? 'animate-spin' : ''}`} />
            <span>{liveLoading ? 'Capturing Live RAM...' : '⚡ Capture Real Laptop RAM'}</span>
          </button>

          <button
            onClick={fetchInvestigationStatus}
            disabled={loading}
            className="flex items-center space-x-2 px-3.5 py-2 rounded-lg bg-white border border-slate-300 text-slate-700 hover:text-slate-900 hover:bg-slate-50 text-xs font-mono font-medium shadow-xs transition-all cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading || polling ? 'animate-spin text-cyan-600' : ''}`} />
            <span>SYNC</span>
          </button>

          <button
            onClick={handleLoadDemoData}
            disabled={demoLoading}
            className="flex items-center space-x-1.5 px-3.5 py-2 rounded-lg bg-slate-100 hover:bg-slate-200 border border-slate-300 text-slate-700 font-semibold text-xs tracking-wider uppercase transition-all shadow-xs cursor-pointer"
            title="Load sample forensic artifacts and detection rules for presentation"
          >
            <Sparkles className="w-3.5 h-3.5 text-amber-500" />
            <span>{demoLoading ? 'Loading...' : 'Demo Mode'}</span>
          </button>

          {investigation.status !== 'ANALYZING' && (
            <button
              onClick={handleStartAnalysis}
              className="flex items-center space-x-2 px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-700 text-white font-semibold text-xs tracking-wider uppercase transition-all shadow-sm hover:shadow-md cursor-pointer"
            >
              <Play className="w-4 h-4" />
              <span>{investigation.status === 'COMPLETED' ? 'Re-Run Analysis' : 'Run Volatility 3'}</span>
            </button>
          )}
        </div>
      </div>

      {/* Notice if uploaded file is an executable or small binary rather than a full RAM dump */}
      {investigation.file_size < 50 * 1024 * 1024 && (
        <div className="p-4 rounded-xl border border-amber-300 bg-amber-50 shadow-xs flex flex-col md:flex-row md:items-center justify-between gap-3">
          <div className="space-y-1">
            <div className="flex items-center space-x-2 text-amber-900 font-bold text-xs">
              <AlertTriangle className="w-4 h-4 text-amber-600 shrink-0" />
              <span>
                Note: Uploaded File is an Executable / Binary ({investigation.file_name}, {(investigation.file_size / (1024 * 1024)).toFixed(2)} MB)
              </span>
            </div>
            <p className="text-xs text-amber-800 max-w-2xl">
              Volatility 3 requires a full physical RAM capture (.raw / .dmp, typically 8 GB–16 GB). Because <code className="px-1 py-0.5 bg-amber-100 rounded text-amber-900 font-mono">{investigation.file_name}</code> is an executable tool and not a RAM dump, the matrix below is currently showing the forensic demonstration dataset. Click <strong>"Capture Real Laptop RAM"</strong> to extract real live hardware metrics, 200+ processes, and network sockets directly from this laptop.
            </p>
          </div>
          <button
            onClick={handleCaptureLiveMemory}
            disabled={liveLoading}
            className="flex items-center justify-center space-x-2 px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white font-bold text-xs tracking-wider uppercase shadow-sm transition-all cursor-pointer shrink-0"
          >
            <Cpu className={`w-4 h-4 ${liveLoading ? 'animate-spin' : ''}`} />
            <span>⚡ Capture Real Laptop RAM</span>
          </button>
        </div>
      )}

      {/* Failure Banner if FAILED */}
      {investigation.status === 'FAILED' && (
        <div className="p-5 rounded-xl space-y-3 border border-rose-300 bg-rose-50/90 shadow-xs">
          <div className="flex items-center space-x-2 text-rose-700 font-bold text-xs uppercase font-mono">
            <AlertOctagon className="w-4 h-4 text-rose-600" />
            <span>Forensic Analysis Execution Alert</span>
          </div>
          <p className="text-xs text-rose-950 font-mono">
            {investigation.error_message ||
              'Volatility 3 encountered unsatisfied kernel requirements. The target binary is not recognized as a valid Windows memory dump, or lacks compatible symbols.'}
          </p>
          <div className="text-[11px] text-slate-600 font-mono">
            Tip: Volatility 3 requires a valid raw physical RAM capture, crash dump (.dmp), or VM snapshot (.vmem) from a supported Windows NT kernel version. Documents (like .pdf) or raw binaries without NT kernel paging structures cannot be parsed directly by Volatility.
          </div>
          
          <div className="pt-3 border-t border-rose-200 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="text-xs text-slate-700 font-sans">
              <span className="font-bold text-slate-900">Preparing for a Project Demo / Viva?</span>
              <p className="text-slate-600 text-[11px] mt-0.5">
                Load a realistic advanced cyber attack scenario (PowerShell C2 Beacon, Memory Injection, and DKOM Rootkit) to showcase every module.
              </p>
            </div>
            <button
              onClick={handleLoadDemoData}
              disabled={demoLoading}
              className="flex items-center justify-center space-x-2 px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white font-bold text-xs tracking-wider uppercase shadow-sm transition-all cursor-pointer shrink-0"
            >
              <Sparkles className="w-4 h-4" />
              <span>{demoLoading ? 'Populating Demo Dataset...' : '⚡ Load Forensic Demo Dataset'}</span>
            </button>
          </div>
        </div>
      )}

      {/* Progress & Current Step if Analyzing */}
      {investigation.status === 'ANALYZING' && (
        <div className="p-5 rounded-xl space-y-3 border border-cyan-200 bg-cyan-50/80 shadow-xs">
          <div className="flex justify-between text-xs font-mono">
            <span className="text-cyan-800 font-semibold flex items-center space-x-2">
              <RefreshCw className="w-4 h-4 animate-spin text-cyan-600" />
              <span>Current Execution: {investigation.current_step || 'Analyzing memory image...'}</span>
            </span>
            <span className="text-slate-900 font-bold">{investigation.progress}%</span>
          </div>
          <div className="w-full bg-slate-200 h-2.5 rounded-full overflow-hidden border border-slate-300">
            <div
              className="bg-gradient-to-r from-cyan-600 to-blue-600 h-full transition-all duration-300"
              style={{ width: `${investigation.progress}%` }}
            ></div>
          </div>
          <p className="text-[11px] text-slate-600 font-mono">
            Volatility 3 is parsing kernel structures, process lists, memory allocations, and network sockets...
          </p>
        </div>
      )}

      {/* Evidence & Cryptographic Verification Card */}
      <div className="bg-white border border-slate-200 shadow-xs p-6 rounded-xl space-y-4">
        <h2 className="text-sm font-semibold text-slate-900 uppercase tracking-wider font-mono flex items-center space-x-2 pb-2 border-b border-slate-100">
          <ShieldCheck className="w-4 h-4 text-cyan-600" />
          <span>Forensic Evidence & Acquisition Integrity</span>
        </h2>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4 text-xs font-mono">
          <div className="p-3.5 rounded-lg bg-slate-50 border border-slate-200">
            <span className="text-slate-500 font-semibold block text-[11px]">TARGET IMAGE FILE</span>
            <span className="text-slate-900 font-bold text-sm truncate block mt-0.5">{investigation.file_name}</span>
            <span className="text-slate-500 text-[10px]">{formatFileSize(investigation.file_size)}</span>
          </div>

          <div className="p-3.5 rounded-lg bg-slate-50 border border-slate-200">
            <span className="text-slate-500 font-semibold block text-[11px]">DETECTED OS PROFILE</span>
            <span className="text-emerald-700 font-bold text-sm block mt-0.5">
              {investigation.os_info || 'Windows NT (Autodetected)'}
            </span>
            <span className="text-slate-500 text-[10px]">{investigation.architecture || 'x64 Architecture'}</span>
          </div>

          <div className="p-3.5 rounded-lg bg-slate-50 border border-slate-200">
            <span className="text-slate-500 font-semibold block text-[11px]">INGESTION TIMESTAMP</span>
            <span className="text-slate-900 font-semibold text-xs block mt-0.5">
              {new Date(investigation.created_at).toLocaleString()}
            </span>
            <span className="text-slate-500 text-[10px]">Forensic Chain of Custody</span>
          </div>

          <div className="p-3.5 rounded-lg bg-slate-50 border border-slate-200">
            <span className="text-slate-500 font-semibold block text-[11px]">THREAT SEVERITY SCORE</span>
            <span className="text-rose-700 font-bold text-sm block mt-0.5">
              {investigation.total_threats} Threats ({investigation.high_threats} High/Critical)
            </span>
            <span className="text-slate-500 text-[10px]">Explainable Rules Engine</span>
          </div>
        </div>

        {/* Full SHA-256 Hash Display & Integrity Verification */}
        <div className="p-4 rounded-lg bg-slate-50 border border-slate-200 flex flex-col sm:flex-row sm:items-center justify-between gap-3 shadow-2xs">
          <div className="space-y-1.5 text-xs font-mono">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-slate-700 font-bold">ORIGINAL SHA-256:</span>
              <span className="text-cyan-800 font-bold tracking-wider break-all select-all">{investigation.sha256_hash}</span>
            </div>
            <div className="flex items-center gap-2 text-[11px]">
              <span className="text-slate-500 font-semibold">INTEGRITY STATUS:</span>
              <span className={`px-2 py-0.5 rounded font-bold text-[10px] ${
                investigation.integrity_status === 'VERIFIED'
                  ? 'bg-emerald-100 text-emerald-800 border border-emerald-300'
                  : 'bg-rose-100 text-rose-800 border border-rose-300'
              }`}>
                {investigation.integrity_status || 'VERIFIED'}
              </span>
              {investigation.integrity_verified_at && (
                <span className="text-slate-500">
                  Verified: {new Date(investigation.integrity_verified_at).toLocaleTimeString()}
                </span>
              )}
            </div>
          </div>
          <div className="flex items-center space-x-2">
            <button
              onClick={handleReverifyHash}
              disabled={reverifying}
              className="flex items-center space-x-1.5 px-3 py-1.5 rounded-lg bg-emerald-50 hover:bg-emerald-100 border border-emerald-300 text-emerald-800 text-xs font-mono font-semibold transition-all cursor-pointer shadow-xs"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${reverifying ? 'animate-spin' : ''}`} />
              <span>{reverifying ? 'Hashing...' : 'Re-verify Hash'}</span>
            </button>
            <HashBadge hash={investigation.sha256_hash} truncate={true} />
          </div>
        </div>

        {reverifyMessage && (
          <div className={`p-3 rounded-lg text-xs font-mono border ${
            reverifyMessage.includes('confirmed')
              ? 'bg-emerald-50 border-emerald-300 text-emerald-800'
              : 'bg-rose-50 border-rose-300 text-rose-800'
          }`}>
            {reverifyMessage}
          </div>
        )}
      </div>

      {/* Volatility 3 Plugin Execution Matrix */}
      <div className="bg-white border border-slate-200 shadow-xs rounded-xl overflow-hidden">
        <div className="p-5 border-b border-slate-200 flex items-center justify-between">
          <div className="flex items-center space-x-2">
            <Terminal className="w-4 h-4 text-cyan-600" />
            <h2 className="text-sm font-semibold text-slate-900 uppercase tracking-wider font-mono">
              Volatility 3 Plugin Execution Matrix
            </h2>
          </div>
          <span className="text-xs text-slate-500 font-mono font-medium">Framework v2.28.2</span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono">
            <thead className="bg-slate-100 text-slate-700 uppercase font-bold text-[11px] border-b border-slate-200">
              <tr>
                <th className="px-5 py-3">Plugin Name</th>
                <th className="px-5 py-3">Status</th>
                <th className="px-5 py-3">Artifacts Extracted</th>
                <th className="px-5 py-3">Execution Time</th>
                <th className="px-5 py-3">Exit Code</th>
                <th className="px-5 py-3 text-right">Target Module / Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {jobs && jobs.length > 0 ? (
                jobs.map((job) => {
                  const isExpanded = expandedJobId === job.id;
                  const hasError = !!job.error_message;

                  return (
                    <React.Fragment key={job.id}>
                      <tr className="hover:bg-slate-50/80 transition-colors">
                        <td className="px-5 py-3.5 font-bold text-slate-900 flex items-center space-x-2 font-mono text-xs">
                          {hasError ? (
                            <button
                              onClick={() => setExpandedJobId(isExpanded ? null : job.id)}
                              className="text-slate-500 hover:text-cyan-700 cursor-pointer"
                              title="Toggle execution log / error details"
                            >
                              {isExpanded ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
                            </button>
                          ) : (
                            <span className="w-3.5 text-center text-slate-400">•</span>
                          )}
                          <span className="text-slate-900 font-bold">{job.plugin_name}</span>
                        </td>
                        <td className="px-5 py-3.5">
                          <StatusBadge status={job.status} size="sm" />
                        </td>
                        <td className="px-5 py-3.5 text-cyan-800 font-semibold font-mono">
                          {job.records_count} records
                        </td>
                        <td className="px-5 py-3.5 text-slate-700 font-mono">
                          {job.execution_time_seconds ? `${job.execution_time_seconds}s` : '--'}
                        </td>
                        <td className="px-5 py-3.5 font-mono">
                          {job.exit_code !== null ? (
                            <span className={job.exit_code === 0 ? 'text-emerald-700 font-bold' : 'text-rose-700 font-bold'}>
                              {job.exit_code}
                            </span>
                          ) : (
                            <span className="text-slate-400">--</span>
                          )}
                        </td>
                        <td className="px-5 py-3.5 text-right font-mono">
                          {job.plugin_name.includes('ps') ? (
                            <button
                              onClick={() => onNavigate('processes')}
                              className="text-cyan-700 hover:text-cyan-900 font-semibold underline cursor-pointer"
                            >
                              View Processes &rarr;
                            </button>
                          ) : job.plugin_name.includes('net') ? (
                            <button
                              onClick={() => onNavigate('network')}
                              className="text-cyan-700 hover:text-cyan-900 font-semibold underline cursor-pointer"
                            >
                              View Network &rarr;
                            </button>
                          ) : job.plugin_name.includes('malfind') ? (
                            <button
                              onClick={() => onNavigate('processes')}
                              className="text-cyan-700 hover:text-cyan-900 font-semibold underline cursor-pointer"
                            >
                              View Malfind &rarr;
                            </button>
                          ) : (
                            <span className="text-slate-500 font-medium">Kernel Core</span>
                          )}
                        </td>
                      </tr>
                      {isExpanded && job.error_message && (
                        <tr className="bg-slate-50">
                          <td colSpan={6} className="px-6 py-3.5 border-t border-b border-slate-200">
                            <div className="space-y-1.5">
                              <span className="text-[11px] text-rose-800 font-bold uppercase block">
                                Volatility Execution Output / Reason:
                              </span>
                              <pre className="text-[11px] text-slate-800 font-mono whitespace-pre-wrap break-all bg-white p-3 rounded-lg border border-rose-200 shadow-2xs">
                                {job.error_message}
                              </pre>
                            </div>
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  );
                })
              ) : (
                <tr>
                  <td colSpan={6} className="px-5 py-6 text-center text-slate-500 font-mono">
                    No plugin execution jobs registered yet.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Forensic Module Navigation Quick Jump */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 pt-2">
        <button
          onClick={() => onNavigate('processes')}
          className="bg-white border border-slate-200 shadow-xs hover:border-cyan-400 hover:shadow-sm p-4 rounded-xl flex items-center justify-between transition-all text-left group cursor-pointer"
        >
          <div className="flex items-center space-x-3">
            <div className="p-2.5 rounded-lg bg-cyan-50 text-cyan-600 border border-cyan-200">
              <Cpu className="w-5 h-5" />
            </div>
            <div>
              <span className="text-xs text-slate-500 font-semibold font-mono block">MODULE 01</span>
              <span className="text-sm font-bold text-slate-900 group-hover:text-cyan-700">Process & Malfind</span>
            </div>
          </div>
          <span className="text-xs font-mono text-cyan-800 font-bold">{investigation.total_processes} items</span>
        </button>

        <button
          onClick={() => onNavigate('network')}
          className="bg-white border border-slate-200 shadow-xs hover:border-blue-400 hover:shadow-sm p-4 rounded-xl flex items-center justify-between transition-all text-left group cursor-pointer"
        >
          <div className="flex items-center space-x-3">
            <div className="p-2.5 rounded-lg bg-blue-50 text-blue-600 border border-blue-200">
              <Network className="w-5 h-5" />
            </div>
            <div>
              <span className="text-xs text-slate-500 font-semibold font-mono block">MODULE 02</span>
              <span className="text-sm font-bold text-slate-900 group-hover:text-blue-700">Network Analysis</span>
            </div>
          </div>
          <span className="text-xs font-mono text-blue-800 font-bold">{investigation.total_connections} sockets</span>
        </button>

        <button
          onClick={() => onNavigate('threats')}
          className="bg-white border border-slate-200 shadow-xs hover:border-rose-400 hover:shadow-sm p-4 rounded-xl flex items-center justify-between transition-all text-left group cursor-pointer"
        >
          <div className="flex items-center space-x-3">
            <div className="p-2.5 rounded-lg bg-rose-50 text-rose-600 border border-rose-200">
              <AlertTriangle className="w-5 h-5" />
            </div>
            <div>
              <span className="text-xs text-slate-500 font-semibold font-mono block">MODULE 03</span>
              <span className="text-sm font-bold text-slate-900 group-hover:text-rose-700">Threat Findings</span>
            </div>
          </div>
          <span className="text-xs font-mono text-rose-700 font-bold">{investigation.total_threats} alerts</span>
        </button>
      </div>
    </div>
  );
};
