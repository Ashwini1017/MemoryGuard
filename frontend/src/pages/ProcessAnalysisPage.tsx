import React, { useEffect, useState } from 'react';
import {
  Cpu,
  Search,
  RefreshCw,
  AlertTriangle,
  Terminal,
  ShieldAlert,
  GitFork,
  Bug,
  List,
  ChevronDown,
  ChevronRight,
  Code,
  Layers,
} from 'lucide-react';
import { api } from '../services/api';
import type { Investigation, ProcessItem, MalfindItem } from '../types';
import type { PageId } from '../components/Sidebar';

interface ProcessAnalysisPageProps {
  investigation: Investigation | null;
  onNavigate: (page: PageId) => void;
}

type ViewMode = 'list' | 'tree' | 'malfind';

export const ProcessAnalysisPage: React.FC<ProcessAnalysisPageProps> = ({
  investigation,
  onNavigate,
}) => {
  const [viewMode, setViewMode] = useState<ViewMode>('list');
  const [processes, setProcesses] = useState<ProcessItem[]>([]);
  const [treeData, setTreeData] = useState<ProcessItem[]>([]);
  const [malfindData, setMalfindData] = useState<MalfindItem[]>([]);
  const [loading, setLoading] = useState(false);
  const [search, setSearch] = useState('');
  const [selectedProcess, setSelectedProcess] = useState<ProcessItem | null>(null);
  const [selectedMalfind, setSelectedMalfind] = useState<MalfindItem | null>(null);

  const fetchProcesses = async () => {
    if (!investigation) return;
    try {
      setLoading(true);
      const res = await api.getProcesses(investigation.id, search);
      setProcesses(res.processes || []);
    } catch (err) {
      console.error('Failed to fetch processes:', err);
    } finally {
      setLoading(false);
    }
  };

  const fetchTree = async () => {
    if (!investigation) return;
    try {
      setLoading(true);
      const res = await api.getProcessTree(investigation.id);
      setTreeData(res.tree || []);
    } catch (err) {
      console.error('Failed to fetch process tree:', err);
    } finally {
      setLoading(false);
    }
  };

  const fetchMalfind = async () => {
    if (!investigation) return;
    try {
      setLoading(true);
      const res = await api.getMalfind(investigation.id);
      setMalfindData(res.malfind || []);
    } catch (err) {
      console.error('Failed to fetch malfind artifacts:', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (viewMode === 'list') {
      fetchProcesses();
    } else if (viewMode === 'tree') {
      fetchTree();
    } else if (viewMode === 'malfind') {
      fetchMalfind();
    }
  }, [investigation?.id, viewMode]);

  const handleSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (viewMode === 'list') {
      fetchProcesses();
    }
  };

  const isSuspicious = (p: ProcessItem) => {
    if (p.is_unlinked) return true;
    const name = (p.ImageFileName || p.Name || '').toLowerCase();
    const cmd = (p.CommandLine || p.Args || '').toLowerCase();
    return (
      ['powershell.exe', 'cmd.exe', 'wscript.exe', 'cscript.exe', 'mimikatz.exe'].includes(name) ||
      cmd.includes('-enc') ||
      cmd.includes('downloadstring') ||
      cmd.includes('bypass')
    );
  };

  if (!investigation) {
    return (
      <div className="cyber-card p-12 rounded-xl text-center space-y-4">
        <Cpu className="w-12 h-12 text-slate-600 mx-auto" />
        <h2 className="text-lg font-bold text-white">No Active Investigation Loaded</h2>
        <p className="text-xs text-slate-400 font-mono">
          Select an investigation from History or Dashboard to analyze process structures.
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

  // Recursive Tree Node Component
  const TreeNode: React.FC<{ node: ProcessItem; depth?: number }> = ({ node, depth = 0 }) => {
    const [collapsed, setCollapsed] = useState(false);
    const children = node.children || node.__children || [];
    const hasChildren = children.length > 0;
    const suspicious = isSuspicious(node);
    const name = node.ImageFileName || node.Name || 'Unknown';

    return (
      <div className="space-y-1 font-mono text-xs">
        <div
          className={`flex items-center space-x-2 py-1.5 px-3 rounded-lg border transition-all cursor-pointer ${
            suspicious
              ? 'bg-rose-50 border-rose-300 hover:bg-rose-100/80 shadow-sm'
              : 'bg-white border-slate-200 hover:bg-slate-50 shadow-sm'
          }`}
          style={{ marginLeft: `${depth * 20}px` }}
          onClick={() => setSelectedProcess(node)}
        >
          {hasChildren ? (
            <button
              type="button"
              onClick={(e) => {
                e.stopPropagation();
                setCollapsed(!collapsed);
              }}
              className="text-slate-500 hover:text-cyan-700 p-0.5"
            >
              {collapsed ? <ChevronRight className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
            </button>
          ) : (
            <span className="w-3.5 text-slate-400 text-center">•</span>
          )}

          <span className="font-bold text-cyan-800">PID {node.PID}</span>
          <span className="text-slate-500 text-[11px] font-semibold">(PPID {node.PPID})</span>
          <span className="font-bold text-slate-900">{name}</span>

          {node.is_unlinked && (
            <span className="px-1.5 py-0.2 text-[9px] rounded bg-rose-100 border border-rose-300 text-rose-800 font-bold">
              DKOM UNLINKED
            </span>
          )}

          {suspicious && !node.is_unlinked && (
            <span className="px-1.5 py-0.2 text-[9px] rounded bg-amber-100 border border-amber-300 text-amber-800 font-bold">
              SUSPICIOUS
            </span>
          )}

          {node.CommandLine && (
            <span className="text-[10px] text-slate-500 truncate max-w-xs font-mono ml-auto hidden sm:inline">
              {node.CommandLine}
            </span>
          )}
        </div>

        {!collapsed && hasChildren && (
          <div className="space-y-1">
            {children.map((c, i) => (
              <TreeNode key={c.PID || i} node={c} depth={depth + 1} />
            ))}
          </div>
        )}
      </div>
    );
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 pb-3 border-b border-slate-200">
        <div>
          <h1 className="text-2xl font-display font-extrabold text-slate-900 tracking-tight flex items-center space-x-3">
            <Cpu className="w-6 h-6 text-cyan-600" />
            <span>Process & Memory Forensics</span>
          </h1>
          <p className="text-sm text-slate-600 mt-1 font-mono">
            Case: <span className="text-cyan-700 font-semibold">{investigation.case_name}</span> ({investigation.case_id})
          </p>
        </div>

        {/* View Mode Toggle */}
        <div className="flex items-center space-x-2 bg-slate-100 p-1 rounded-lg border border-slate-200">
          <button
            onClick={() => setViewMode('list')}
            className={`flex items-center space-x-1.5 px-3 py-1.5 rounded-md text-xs font-mono transition-all cursor-pointer ${
              viewMode === 'list'
                ? 'bg-cyan-600 text-white font-semibold shadow-xs'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            <List className="w-3.5 h-3.5" />
            <span>PsList & Scan</span>
          </button>
          <button
            onClick={() => setViewMode('tree')}
            className={`flex items-center space-x-1.5 px-3 py-1.5 rounded-md text-xs font-mono transition-all cursor-pointer ${
              viewMode === 'tree'
                ? 'bg-cyan-600 text-white font-semibold shadow-xs'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            <GitFork className="w-3.5 h-3.5" />
            <span>PsTree Hierarchy</span>
          </button>
          <button
            onClick={() => setViewMode('malfind')}
            className={`flex items-center space-x-1.5 px-3 py-1.5 rounded-md text-xs font-mono transition-all cursor-pointer ${
              viewMode === 'malfind'
                ? 'bg-cyan-600 text-white font-semibold shadow-xs'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            <Bug className="w-3.5 h-3.5" />
            <span>Malfind (Injection)</span>
          </button>
        </div>
      </div>

      {/* Mode 1: List View (PsList & PsScan) */}
      {viewMode === 'list' && (
        <div className="space-y-4">
          <form onSubmit={handleSearchSubmit} className="flex items-center space-x-3">
            <div className="relative">
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search PID, PPID, or Name..."
                className="w-64 px-3.5 py-2 pl-9 rounded-lg bg-[#070D1F] border border-[#1E2D5A] text-white text-xs font-mono placeholder:text-slate-600 focus:outline-none focus:border-cyan-400"
              />
              <Search className="w-4 h-4 text-slate-500 absolute left-3 top-2.5" />
            </div>
            <button
              type="submit"
              disabled={loading}
              className="flex items-center space-x-1.5 px-3 py-2 rounded-lg bg-[#0E1838] border border-[#1E2D5A] text-slate-300 hover:text-white text-xs font-mono"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin text-cyan-400' : ''}`} />
              <span>FILTER</span>
            </button>
          </form>

          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            <div className={`bg-white border border-slate-200 shadow-xs rounded-xl overflow-hidden ${selectedProcess ? 'lg:col-span-2' : 'lg:col-span-3'}`}>
              <div className="p-4 border-b border-slate-200 flex justify-between items-center bg-slate-50">
                <span className="text-xs font-mono text-slate-700 font-semibold">
                  DISCOVERED PROCESS ARTIFACTS ({processes.length})
                </span>
                <span className="text-[11px] text-slate-500 font-mono">Click a row to inspect memory telemetry</span>
              </div>

              <div className="overflow-x-auto max-h-[600px] overflow-y-auto">
                <table className="w-full text-left text-xs font-mono">
                  <thead className="bg-slate-100 text-slate-700 uppercase font-bold text-[11px] border-b border-slate-200 sticky top-0 z-10">
                    <tr>
                      <th className="px-4 py-3">PID</th>
                      <th className="px-4 py-3">PPID</th>
                      <th className="px-4 py-3">Image File Name</th>
                      <th className="px-4 py-3">Source Plugin</th>
                      <th className="px-4 py-3">Threads</th>
                      <th className="px-4 py-3">Handles</th>
                      <th className="px-4 py-3">Created Time</th>
                      <th className="px-4 py-3 text-right">Indicator</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {processes.length > 0 ? (
                      processes.map((p, idx) => {
                        const suspicious = isSuspicious(p);
                        const isSelected = selectedProcess?.PID === p.PID;

                        return (
                          <tr
                            key={idx}
                            onClick={() => setSelectedProcess(p)}
                            className={`cursor-pointer transition-colors ${
                              isSelected
                                ? 'bg-cyan-50 border-l-4 border-cyan-600'
                                : suspicious
                                ? 'bg-rose-50/70 hover:bg-rose-100/60'
                                : 'hover:bg-slate-50'
                            }`}
                          >
                            <td className="px-4 py-3 font-bold text-cyan-700">{p.PID ?? 'N/A'}</td>
                            <td className="px-4 py-3 text-slate-600">{p.PPID ?? 'N/A'}</td>
                            <td className="px-4 py-3 font-semibold text-slate-900 flex items-center space-x-2">
                              <span>{p.ImageFileName || p.Name || 'Unknown'}</span>
                              {suspicious && (
                                <span className="p-0.5 rounded bg-rose-100 text-rose-700 border border-rose-300" title="Flagged by heuristic rules">
                                  <AlertTriangle className="w-3 h-3" />
                                </span>
                              )}
                            </td>
                            <td className="px-4 py-3">
                              <span
                                className={`px-2 py-0.5 rounded text-[10px] font-mono font-medium ${
                                  p.source_plugin === 'windows.psscan'
                                    ? 'bg-amber-100 text-amber-800 border border-amber-300'
                                    : 'bg-cyan-100 text-cyan-800 border border-cyan-200'
                                }`}
                              >
                                {p.source_plugin || 'windows.pslist'}
                              </span>
                            </td>
                            <td className="px-4 py-3 text-slate-700">{p.Threads ?? '--'}</td>
                            <td className="px-4 py-3 text-slate-700">{p.Handles ?? '--'}</td>
                            <td className="px-4 py-3 text-slate-500 whitespace-nowrap">
                              {p.CreateTime ? String(p.CreateTime).substring(0, 19) : '--'}
                            </td>
                            <td className="px-4 py-3 text-right">
                              {p.is_unlinked ? (
                                <span className="px-2 py-0.5 rounded bg-rose-100 text-rose-700 border border-rose-300 text-[10px] font-bold">
                                  DKOM UNLINKED
                                </span>
                              ) : suspicious ? (
                                <span className="px-2 py-0.5 rounded bg-amber-100 text-amber-800 border border-amber-300 text-[10px] font-bold">
                                  SUSPICIOUS
                                </span>
                              ) : (
                                <span className="text-slate-400 text-[10px]">NORMAL</span>
                              )}
                            </td>
                          </tr>
                        );
                      })
                    ) : (
                      <tr>
                        <td colSpan={8} className="px-4 py-8 text-center text-slate-500">
                          {loading
                            ? 'Extracting process artifacts via Volatility 3...'
                            : 'No process artifacts found. Run Volatility 3 analysis from Memory Results.'}
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>

            {/* Selected Process Detail Panel */}
            {selectedProcess && (
              <div className="cyber-card p-5 rounded-xl space-y-4 bg-white border border-slate-200 shadow-sm">
                <div className="flex items-center justify-between pb-3 border-b border-slate-200">
                  <div className="flex items-center space-x-2">
                    <Terminal className="w-4 h-4 text-cyan-700" />
                    <h2 className="text-xs font-bold text-slate-900 uppercase tracking-wider font-mono">
                      Process Inspector
                    </h2>
                  </div>
                  <button
                    onClick={() => setSelectedProcess(null)}
                    className="text-slate-500 hover:text-slate-900 text-xs font-mono font-bold"
                  >
                    CLOSE [x]
                  </button>
                </div>

                <div className="space-y-3 font-mono text-xs">
                  <div className="p-3 rounded-lg bg-slate-50 border border-slate-200 space-y-1.5">
                    <div className="text-cyan-800 font-bold text-sm">
                      {selectedProcess.ImageFileName || selectedProcess.Name}
                    </div>
                    <div className="text-slate-600 text-[11px]">
                      PID: <span className="text-slate-900 font-bold">{selectedProcess.PID}</span> • PPID:{' '}
                      <span className="text-slate-900 font-bold">{selectedProcess.PPID}</span>
                    </div>
                    <div className="text-[11px] text-slate-600">
                      SOURCE: <span className="text-cyan-800 font-bold">{selectedProcess.source_plugin || 'windows.pslist'}</span>
                    </div>
                  </div>

                  {(selectedProcess.CommandLine || selectedProcess.Args) && (
                    <div>
                      <span className="text-[11px] text-slate-600 font-bold block mb-1">COMMAND LINE INVOCATION:</span>
                      <div className="p-2.5 rounded bg-slate-900 border border-slate-800 text-cyan-300 text-[11px] break-all max-h-28 overflow-y-auto">
                        {selectedProcess.CommandLine || selectedProcess.Args}
                      </div>
                    </div>
                  )}

                  <div className="space-y-1.5 pt-2 border-t border-slate-200 text-[11px]">
                    <div className="flex justify-between">
                      <span className="text-slate-600">SESSION ID:</span>
                      <span className="text-slate-900 font-semibold">{selectedProcess.SessionId ?? '0'}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-slate-600">THREADS:</span>
                      <span className="text-slate-900 font-semibold">{selectedProcess.Threads ?? 'N/A'}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-slate-600">HANDLES:</span>
                      <span className="text-slate-900 font-semibold">{selectedProcess.Handles ?? 'N/A'}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-slate-600">EXIT TIME:</span>
                      <span className="text-slate-900 font-semibold">{selectedProcess.ExitTime || 'Active / Still Running'}</span>
                    </div>
                  </div>

                  {selectedProcess.is_unlinked && (
                    <div className="p-3 rounded-lg bg-rose-50 border border-rose-300 text-rose-900 text-[11px] space-y-1">
                      <span className="font-bold flex items-center space-x-1 text-rose-700">
                        <ShieldAlert className="w-3.5 h-3.5" />
                        <span>DKOM Process Hiding Detected</span>
                      </span>
                      <p className="text-slate-700">
                        Carved from pool tags by PsScan but unlinked from the active EPROCESS doubly linked list. High confidence rootkit/stealth activity.
                      </p>
                    </div>
                  )}

                  {isSuspicious(selectedProcess) && !selectedProcess.is_unlinked && (
                    <div className="p-3 rounded-lg bg-amber-50 border border-amber-300 text-amber-900 text-[11px] space-y-1">
                      <span className="font-bold flex items-center space-x-1 text-amber-800">
                        <AlertTriangle className="w-3.5 h-3.5" />
                        <span>Heuristic Anomaly Flag</span>
                      </span>
                      <p className="text-slate-700">
                        Process characteristics match patterns for script execution, living-off-the-land binaries, or anomalous arguments.
                      </p>
                    </div>
                  )}
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Mode 2: Hierarchical Tree View (PsTree) */}
      {viewMode === 'tree' && (
        <div className="cyber-card rounded-xl p-6 space-y-4 bg-white border border-slate-200 shadow-sm">
          <div className="flex items-center justify-between pb-3 border-b border-slate-200">
            <div className="flex items-center space-x-2">
              <GitFork className="w-4 h-4 text-cyan-700" />
              <h2 className="text-sm font-semibold text-slate-900 uppercase tracking-wider font-mono">
                Process Tree Hierarchy (PsTree)
              </h2>
            </div>
            <button
              onClick={fetchTree}
              disabled={loading}
              className="flex items-center space-x-1.5 px-3 py-1.5 rounded-lg bg-slate-800 border border-slate-700 text-white hover:bg-slate-900 text-xs font-mono font-semibold"
            >
              <RefreshCw className={`w-3 h-3 ${loading ? 'animate-spin text-cyan-400' : ''}`} />
              <span>RELOAD TREE</span>
            </button>
          </div>

          {treeData.length > 0 ? (
            <div className="space-y-2 max-h-[700px] overflow-y-auto pr-2">
              {treeData.map((root, i) => (
                <TreeNode key={root.PID || i} node={root} />
              ))}
            </div>
          ) : (
            <div className="py-12 text-center text-slate-500 font-mono text-xs">
              {loading
                ? 'Building process hierarchy...'
                : 'No process tree artifacts found. Run Volatility 3 analysis to generate PsTree.'}
            </div>
          )}
        </div>
      )}

      {/* Mode 3: Code Injection (Malfind) */}
      {viewMode === 'malfind' && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            <div className={`cyber-card rounded-xl overflow-hidden bg-white border border-slate-200 shadow-sm ${selectedMalfind ? 'lg:col-span-2' : 'lg:col-span-3'}`}>
              <div className="p-4 border-b border-slate-200 flex justify-between items-center bg-slate-50">
                <div className="flex items-center space-x-2">
                  <Bug className="w-4 h-4 text-rose-600" />
                  <span className="text-xs font-mono text-slate-800 font-bold uppercase">
                    Injected Memory Regions ({malfindData.length})
                  </span>
                </div>
                <span className="text-[11px] text-slate-500 font-mono">Click a row to view Disassembly & Hexdump</span>
              </div>

              <div className="overflow-x-auto max-h-[600px] overflow-y-auto">
                <table className="w-full text-left text-xs font-mono">
                  <thead className="bg-slate-100 text-slate-700 font-bold uppercase text-[11px] border-b border-slate-200 sticky top-0 z-10">
                    <tr>
                      <th className="px-4 py-3">PID</th>
                      <th className="px-4 py-3">Process</th>
                      <th className="px-4 py-3">Start VPN</th>
                      <th className="px-4 py-3">End VPN</th>
                      <th className="px-4 py-3">Protection</th>
                      <th className="px-4 py-3">Commit Charge</th>
                      <th className="px-4 py-3">Tag</th>
                      <th className="px-4 py-3 text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200">
                    {malfindData.length > 0 ? (
                      malfindData.map((m, idx) => {
                        const isSelected = selectedMalfind === m;
                        const isRWX = (m.Protection || '').includes('EXECUTE_READWRITE');

                        return (
                          <tr
                            key={idx}
                            onClick={() => setSelectedMalfind(m)}
                            className={`cursor-pointer transition-colors ${
                              isSelected
                                ? 'bg-cyan-50 border-l-4 border-cyan-600'
                                : isRWX
                                ? 'bg-rose-50 hover:bg-rose-100/70'
                                : 'hover:bg-slate-50'
                            }`}
                          >
                            <td className="px-4 py-3 font-bold text-cyan-800">{m.PID ?? 'N/A'}</td>
                            <td className="px-4 py-3 font-bold text-slate-900">{m.Process || m.Name || 'Unknown'}</td>
                            <td className="px-4 py-3 text-cyan-800 font-mono font-medium">{m['Start VPN'] || 'N/A'}</td>
                            <td className="px-4 py-3 text-slate-600 font-mono">{m['End VPN'] || 'N/A'}</td>
                            <td className="px-4 py-3">
                              <span
                                className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                                  isRWX
                                    ? 'bg-rose-100 text-rose-800 border border-rose-300'
                                    : 'bg-slate-100 text-slate-700 border border-slate-300'
                                }`}
                              >
                                {m.Protection || 'PAGE_EXECUTE_READWRITE'}
                              </span>
                            </td>
                            <td className="px-4 py-3 text-slate-700">{m.CommitCharge ?? '--'}</td>
                            <td className="px-4 py-3 text-slate-600">{m.Tag || 'VadS'}</td>
                            <td className="px-4 py-3 text-right text-cyan-700 font-bold hover:underline">
                              Inspect &rarr;
                            </td>
                          </tr>
                        );
                      })
                    ) : (
                      <tr>
                        <td colSpan={8} className="px-4 py-8 text-center text-slate-500">
                          {loading
                            ? 'Scanning for injected memory regions via windows.malware.malfind...'
                            : 'No injected memory allocations detected by Malfind.'}
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>

            {/* Selected Malfind Inspection Panel */}
            {selectedMalfind && (
              <div className="cyber-card p-5 rounded-xl space-y-4 bg-white border border-slate-200 shadow-sm">
                <div className="flex items-center justify-between pb-3 border-b border-slate-200">
                  <div className="flex items-center space-x-2">
                    <Code className="w-4 h-4 text-cyan-700" />
                    <h2 className="text-xs font-bold text-slate-900 uppercase tracking-wider font-mono">
                      Payload Inspector
                    </h2>
                  </div>
                  <button
                    onClick={() => setSelectedMalfind(null)}
                    className="text-slate-500 hover:text-slate-900 text-xs font-mono font-bold"
                  >
                    CLOSE [x]
                  </button>
                </div>

                <div className="space-y-3 font-mono text-xs">
                  <div className="p-3 rounded-lg bg-slate-50 border border-slate-200 space-y-1">
                    <div className="text-rose-700 font-bold">
                      {selectedMalfind.Process || 'Target Process'} (PID {selectedMalfind.PID})
                    </div>
                    <div className="text-slate-600 text-[11px]">
                      Range: <span className="text-cyan-800 font-bold">{selectedMalfind['Start VPN']} - {selectedMalfind['End VPN']}</span>
                    </div>
                    <div className="text-slate-600 text-[11px]">
                      Protection: <span className="text-rose-700 font-bold">{selectedMalfind.Protection || 'PAGE_EXECUTE_READWRITE'}</span>
                    </div>
                  </div>

                  {selectedMalfind.Disasm && (
                    <div className="space-y-1">
                      <span className="text-[11px] text-slate-600 font-bold block">DISASSEMBLY:</span>
                      <pre className="p-3 rounded bg-slate-900 border border-slate-800 text-emerald-400 text-[10px] overflow-x-auto max-h-48 overflow-y-auto">
                        {selectedMalfind.Disasm}
                      </pre>
                    </div>
                  )}

                  {selectedMalfind.Hexdump && (
                    <div className="space-y-1">
                      <span className="text-[11px] text-slate-600 font-bold block">HEX DUMP:</span>
                      <pre className="p-3 rounded bg-slate-900 border border-slate-800 text-cyan-300 text-[10px] overflow-x-auto max-h-48 overflow-y-auto">
                        {selectedMalfind.Hexdump}
                      </pre>
                    </div>
                  )}

                  {selectedMalfind.Notes && (
                    <div className="p-2.5 rounded bg-slate-50 border border-slate-200 text-slate-800 text-[11px]">
                      <span className="text-slate-500 font-bold block mb-0.5">NOTES:</span>
                      {selectedMalfind.Notes}
                    </div>
                  )}
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
