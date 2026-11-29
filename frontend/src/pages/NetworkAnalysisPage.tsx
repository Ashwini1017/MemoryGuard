import React, { useEffect, useState } from 'react';
import {
  Network,
  Search,
  RefreshCw,
  AlertOctagon,
  ShieldAlert,
  ArrowRight,
  Globe,
  Radio,
} from 'lucide-react';
import { api } from '../services/api';
import type { Investigation, NetworkItem } from '../types';
import type { PageId } from '../components/Sidebar';

interface NetworkAnalysisPageProps {
  investigation: Investigation | null;
  onNavigate: (page: PageId) => void;
}

export const NetworkAnalysisPage: React.FC<NetworkAnalysisPageProps> = ({
  investigation,
  onNavigate,
}) => {
  const [connections, setConnections] = useState<NetworkItem[]>([]);
  const [loading, setLoading] = useState(false);
  const [search, setSearch] = useState('');
  const [protoFilter, setProtoFilter] = useState('');

  const SUSPICIOUS_PORTS = [4444, 1337, 5555, 6666, 8888, 9999, 31337];

  const fetchConnections = async () => {
    if (!investigation) return;
    try {
      setLoading(true);
      const res = await api.getNetworkConnections(
        investigation.id,
        search,
        protoFilter || undefined
      );
      setConnections(res.connections || []);
    } catch (err) {
      console.error('Failed to fetch network connections:', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchConnections();
  }, [investigation?.id, protoFilter]);

  const handleSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    fetchConnections();
  };

  const isSuspiciousSocket = (c: NetworkItem) => {
    const fPort = Number(c.ForeignPort);
    const owner = (c.Owner || '').toLowerCase();
    return (
      SUSPICIOUS_PORTS.includes(fPort) ||
      (['cmd.exe', 'powershell.exe', 'pwsh.exe'].includes(owner) &&
        c.ForeignAddr &&
        !['127.0.0.1', '0.0.0.0', '::1'].includes(c.ForeignAddr))
    );
  };

  if (!investigation) {
    return (
      <div className="cyber-card p-12 rounded-xl text-center space-y-4">
        <Network className="w-12 h-12 text-slate-600 mx-auto" />
        <h2 className="text-lg font-bold text-white">No Active Investigation Loaded</h2>
        <p className="text-xs text-slate-400 font-mono">
          Select an investigation to analyze memory socket artifacts.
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

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-3 border-b border-slate-200">
        <div>
          <h1 className="text-2xl font-display font-extrabold text-slate-900 tracking-tight flex items-center space-x-3">
            <Network className="w-6 h-6 text-cyan-600" />
            <span>Network Socket Analysis (NetScan)</span>
          </h1>
          <p className="text-sm text-slate-600 mt-1 font-mono">
            Case: <span className="text-cyan-700 font-semibold">{investigation.case_name}</span> ({investigation.case_id})
          </p>
        </div>

        <form onSubmit={handleSearchSubmit} className="flex flex-wrap items-center gap-3">
          {/* Protocol Filter */}
          <select
            value={protoFilter}
            onChange={(e) => setProtoFilter(e.target.value)}
            className="px-3 py-2 rounded-lg bg-white border border-slate-300 text-slate-800 text-xs font-mono focus:outline-none focus:border-cyan-500 shadow-xs"
          >
            <option value="">ALL PROTOCOLS</option>
            <option value="TCP">TCP ONLY</option>
            <option value="UDP">UDP ONLY</option>
          </select>

          <div className="relative">
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter IP, Port, or Owner..."
              className="w-56 px-3.5 py-2 pl-9 rounded-lg bg-white border border-slate-300 text-slate-900 text-xs font-mono placeholder:text-slate-400 focus:outline-none focus:border-cyan-500 shadow-xs"
            />
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
          </div>

          <button
            type="submit"
            disabled={loading}
            className="flex items-center space-x-1.5 px-3 py-2 rounded-lg bg-white border border-slate-300 text-slate-700 hover:text-slate-900 hover:bg-slate-50 text-xs font-mono font-medium shadow-xs cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin text-cyan-600' : ''}`} />
            <span>APPLY</span>
          </button>
        </form>
      </div>

      {/* Sockets Table */}
      <div className="bg-white border border-slate-200 shadow-xs rounded-xl overflow-hidden">
        <div className="p-4 border-b border-slate-200 flex justify-between items-center bg-slate-50">
          <div className="flex items-center space-x-2 text-xs font-mono text-slate-700 font-semibold">
            <Globe className="w-4 h-4 text-cyan-600" />
            <span>EXTRACTED SOCKET OBJECTS ({connections.length})</span>
          </div>
          <span className="text-[11px] text-slate-500 font-mono">
            Includes active sockets, historical TCP endpoints, and listening UDP handles
          </span>
        </div>

        <div className="overflow-x-auto max-h-[620px] overflow-y-auto">
          <table className="w-full text-left text-xs font-mono">
            <thead className="bg-slate-100 text-slate-700 uppercase font-bold text-[11px] border-b border-slate-200 sticky top-0 z-10">
              <tr>
                <th className="px-5 py-3">Proto</th>
                <th className="px-5 py-3">Local Address:Port</th>
                <th className="px-5 py-3">Foreign Address:Port</th>
                <th className="px-5 py-3">State</th>
                <th className="px-5 py-3">Owner Process</th>
                <th className="px-5 py-3 text-right">Risk Tag</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {connections.length > 0 ? (
                connections.map((conn, idx) => {
                  const suspicious = isSuspiciousSocket(conn);

                  return (
                    <tr
                      key={idx}
                      className={`hover:bg-slate-50/80 transition-colors ${
                        suspicious ? 'bg-rose-50/70 hover:bg-rose-100/60' : ''
                      }`}
                    >
                      <td className="px-5 py-3 font-bold text-cyan-700">
                        {conn.Proto || 'TCP'}
                      </td>
                      <td className="px-5 py-3 text-slate-900 font-semibold">
                        {conn.LocalAddr || '0.0.0.0'}:{conn.LocalPort ?? '--'}
                      </td>
                      <td className="px-5 py-3 text-slate-700">
                        {conn.ForeignAddr ? (
                          <span className={suspicious ? 'text-rose-700 font-bold' : ''}>
                            {conn.ForeignAddr}:{conn.ForeignPort ?? '--'}
                          </span>
                        ) : (
                          <span className="text-slate-400">--</span>
                        )}
                      </td>
                      <td className="px-5 py-3">
                        <span
                          className={`px-2 py-0.5 rounded text-[10px] font-medium font-mono ${
                            conn.State === 'ESTABLISHED'
                              ? 'bg-emerald-100 text-emerald-800 border border-emerald-300'
                              : conn.State === 'LISTENING'
                              ? 'bg-sky-100 text-sky-800 border border-sky-300'
                              : 'text-slate-500'
                          }`}
                        >
                          {conn.State || 'LISTENING'}
                        </span>
                      </td>
                      <td className="px-5 py-3 text-slate-900 font-medium">
                        {conn.Owner || 'Unknown'} (PID: <span className="text-cyan-700 font-bold">{conn.PID ?? 'N/A'}</span>)
                      </td>
                      <td className="px-5 py-3 text-right">
                        {suspicious ? (
                          <span className="inline-flex items-center space-x-1 px-2 py-0.5 rounded bg-rose-100 text-rose-700 border border-rose-300 text-[10px] font-bold">
                            <AlertOctagon className="w-3 h-3 text-rose-600" />
                            <span>SUSPICIOUS C2/PORT</span>
                          </span>
                        ) : (
                          <span className="text-slate-400 text-[10px]">LEGITIMATE</span>
                        )}
                      </td>
                    </tr>
                  );
                })
              ) : (
                <tr>
                  <td colSpan={6} className="px-5 py-8 text-center text-slate-500">
                    {loading
                      ? 'Scanning memory layer for network sockets...'
                      : 'No network socket artifacts recovered. Run Volatility 3 NetScan analysis.'}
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
