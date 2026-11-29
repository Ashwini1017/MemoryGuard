import React, { useEffect, useState } from 'react';
import {
  History,
  Search,
  RefreshCw,
  Trash2,
  FileText,
  AlertTriangle,
  Download,
  ShieldAlert,
  ArrowRight,
  HardDrive,
} from 'lucide-react';
import { api } from '../services/api';
import type { Investigation } from '../types';
import { StatusBadge } from '../components/StatusBadge';
import { HashBadge } from '../components/HashBadge';
import type { PageId } from '../components/Sidebar';

interface InvestigationHistoryPageProps {
  onSelectCase: (investigation: Investigation, targetPage?: PageId) => void;
  onNavigate: (page: PageId) => void;
  currentCaseId?: string;
}

export const InvestigationHistoryPage: React.FC<InvestigationHistoryPageProps> = ({
  onSelectCase,
  onNavigate,
  currentCaseId,
}) => {
  const [investigations, setInvestigations] = useState<Investigation[]>([]);
  const [loading, setLoading] = useState(false);
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [deleteConfirmId, setDeleteConfirmId] = useState<number | null>(null);

  const fetchHistory = async () => {
    try {
      setLoading(true);
      const data = await api.getInvestigations({
        search: search.trim() || undefined,
        status_filter: statusFilter || undefined,
      });
      setInvestigations(data);
    } catch (err) {
      console.error('Failed to load investigation history:', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchHistory();
  }, [statusFilter]);

  const handleSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    fetchHistory();
  };

  const handleDelete = async (id: number) => {
    try {
      await api.deleteInvestigation(id);
      setDeleteConfirmId(null);
      fetchHistory();
    } catch (err) {
      console.error('Failed to delete investigation:', err);
      alert('Failed to delete investigation record.');
    }
  };

  const formatFileSize = (bytes: number) => {
    const mb = bytes / (1024 * 1024);
    if (mb >= 1024) return `${(mb / 1024).toFixed(2)} GB`;
    return `${mb.toFixed(2)} MB`;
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
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-3 border-b border-slate-200">
        <div>
          <h1 className="text-2xl font-display font-extrabold text-slate-900 tracking-tight flex items-center space-x-3">
            <History className="w-6 h-6 text-cyan-600" />
            <span>Forensic Investigation Archive</span>
          </h1>
          <p className="text-sm text-slate-600 mt-1 font-mono">
            Historical chain-of-custody records, SHA-256 evidence vaults and completed memory analyses.
          </p>
        </div>

        <form onSubmit={handleSearchSubmit} className="flex flex-wrap items-center gap-3">
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="px-3.5 py-2 rounded-lg bg-white border border-slate-300 text-slate-800 text-xs font-mono focus:outline-none focus:border-cyan-500 shadow-xs"
          >
            <option value="">ALL STATUSES</option>
            <option value="COMPLETED">COMPLETED</option>
            <option value="ANALYZING">ANALYZING</option>
            <option value="UPLOADED">UPLOADED</option>
            <option value="FAILED">FAILED</option>
          </select>

          <div className="relative">
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search Case, Hash, or Investigator..."
              className="w-64 px-3.5 py-2 pl-9 rounded-lg bg-white border border-slate-300 text-slate-900 text-xs font-mono placeholder:text-slate-400 focus:outline-none focus:border-cyan-500 shadow-xs"
            />
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
          </div>

          <button
            type="submit"
            disabled={loading}
            className="flex items-center space-x-1.5 px-3.5 py-2 rounded-lg bg-white border border-slate-300 text-slate-700 hover:text-slate-900 hover:bg-slate-50 text-xs font-mono font-medium shadow-xs cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin text-cyan-600' : ''}`} />
            <span>SEARCH</span>
          </button>
        </form>
      </div>

      {/* Case Table */}
      <div className="bg-white border border-slate-200 shadow-xs rounded-xl overflow-hidden">
        <div className="p-4 border-b border-slate-200 flex justify-between items-center bg-slate-50">
          <span className="text-xs font-mono text-slate-700 font-semibold">
            RECORDED INVESTIGATIONS ({investigations.length})
          </span>
          <button
            onClick={() => onNavigate('new')}
            className="text-xs text-cyan-700 hover:text-cyan-900 font-mono font-semibold cursor-pointer"
          >
            + Ingest New Dump
          </button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono">
            <thead className="bg-slate-100 text-slate-700 uppercase font-bold text-[11px] border-b border-slate-200">
              <tr>
                <th className="px-5 py-3.5">Case Reference</th>
                <th className="px-5 py-3.5">Case Name</th>
                <th className="px-5 py-3.5">Investigator</th>
                <th className="px-5 py-3.5">Target Image</th>
                <th className="px-5 py-3.5">SHA-256 Hash</th>
                <th className="px-5 py-3.5">Status</th>
                <th className="px-5 py-3.5">Risk Score</th>
                <th className="px-5 py-3.5">Threats</th>
                <th className="px-5 py-3.5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {investigations.length > 0 ? (
                investigations.map((inv) => {
                  const isCurrent = currentCaseId === inv.case_id;
                  const score = inv.risk_score || 0;
                  const level = inv.risk_level || 'MINIMAL';

                  return (
                    <tr
                      key={inv.id}
                      className={`hover:bg-slate-50/80 transition-colors ${
                        isCurrent ? 'bg-cyan-50/60 border-l-4 border-cyan-600' : ''
                      }`}
                    >
                      <td className="px-5 py-3.5 font-bold text-cyan-700 whitespace-nowrap">
                        {inv.case_id}
                        {isCurrent && (
                          <span className="ml-2 px-1.5 py-0.5 rounded bg-cyan-100 text-cyan-800 border border-cyan-200 text-[9px] font-bold">
                            ACTIVE
                          </span>
                        )}
                        <span className="block text-[10px] text-slate-500 font-normal">
                          {new Date(inv.created_at).toLocaleDateString()}
                        </span>
                      </td>
                      <td className="px-5 py-3.5 font-sans font-semibold text-slate-900 whitespace-nowrap">
                        {inv.case_name}
                      </td>
                      <td className="px-5 py-3.5 text-slate-700 font-sans whitespace-nowrap">
                        {inv.investigator}
                      </td>
                      <td className="px-5 py-3.5 text-slate-600 whitespace-nowrap">
                        <span className="text-slate-900 font-medium block">{inv.file_name}</span>
                        <span className="text-slate-500 text-[10px]">{formatFileSize(inv.file_size)}</span>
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
                      <td className="px-5 py-3.5 whitespace-nowrap">
                        {inv.total_threats > 0 ? (
                          <button
                            onClick={() => onSelectCase(inv, 'threats')}
                            className="text-rose-700 font-bold hover:underline cursor-pointer"
                            title="Inspect threat findings"
                          >
                            {inv.total_threats} alerts ({inv.high_threats} high)
                          </button>
                        ) : (
                          <span className="text-slate-500">0 alerts</span>
                        )}
                      </td>
                      <td className="px-5 py-3.5 text-right whitespace-nowrap">
                        <div className="flex items-center justify-end space-x-1.5">
                          <button
                            onClick={() => onSelectCase(inv, 'results')}
                            className="px-2.5 py-1 rounded bg-slate-100 hover:bg-cyan-600 hover:text-white text-slate-700 border border-slate-200 text-[11px] font-semibold transition-all cursor-pointer shadow-2xs"
                            title="Inspect Memory Analysis Results"
                          >
                            Inspect
                          </button>
                          <button
                            onClick={() => onSelectCase(inv, 'report')}
                            className="p-1.5 rounded bg-slate-100 hover:bg-cyan-600 hover:text-white text-slate-600 border border-slate-200 transition-colors cursor-pointer shadow-2xs"
                            title="View Forensic Report"
                          >
                            <FileText className="w-3.5 h-3.5" />
                          </button>
                          <a
                            href={api.getReportPdfDownloadUrl(inv.id)}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="p-1.5 rounded bg-slate-100 hover:bg-cyan-600 hover:text-white text-slate-600 border border-slate-200 transition-colors cursor-pointer shadow-2xs"
                            title="Direct Download PDF Report"
                          >
                            <Download className="w-3.5 h-3.5" />
                          </a>
                          <button
                            onClick={() => setDeleteConfirmId(inv.id)}
                            className="p-1.5 rounded bg-slate-100 hover:bg-rose-600 hover:text-white text-slate-400 hover:text-white border border-slate-200 transition-colors cursor-pointer shadow-2xs"
                            title="Delete Case"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })
              ) : (
                <tr>
                  <td colSpan={9} className="px-5 py-10 text-center text-slate-500 font-mono">
                    {loading
                      ? 'Loading historical cases from database...'
                      : 'No investigation records match your filter criteria.'}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Delete Confirmation Modal */}
      {deleteConfirmId !== null && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-sm p-4">
          <div className="cyber-card p-6 rounded-xl max-w-md w-full space-y-4 border-red-500/50">
            <div className="flex items-center space-x-3 text-red-400">
              <AlertTriangle className="w-6 h-6" />
              <h3 className="text-base font-bold text-white">Permanently Delete Evidence Record?</h3>
            </div>
            <p className="text-xs text-slate-300 font-mono">
              This will remove the investigation, associated parsed artifacts, and stored memory dump files from the host filesystem. This action cannot be undone.
            </p>
            <div className="flex justify-end space-x-3 pt-2">
              <button
                onClick={() => setDeleteConfirmId(null)}
                className="px-4 py-2 rounded-lg bg-[#0E1838] border border-[#1E2D5A] text-slate-300 hover:text-white text-xs font-mono"
              >
                Cancel
              </button>
              <button
                onClick={() => handleDelete(deleteConfirmId)}
                className="px-4 py-2 rounded-lg bg-red-600 hover:bg-red-500 text-white text-xs font-mono font-bold"
              >
                Confirm Delete
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
