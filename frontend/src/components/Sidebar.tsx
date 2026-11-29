import React from 'react';
import {
  LayoutDashboard,
  UploadCloud,
  Cpu,
  Network,
  AlertTriangle,
  History,
  FileText,
  Binary,
  LogOut,
  User as UserIcon,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';

export type PageId =
  | 'dashboard'
  | 'new'
  | 'results'
  | 'processes'
  | 'network'
  | 'threats'
  | 'history'
  | 'report';

interface SidebarProps {
  activePage: PageId;
  onNavigate: (page: PageId) => void;
  threatCount?: number;
  hasActiveCase: boolean;
}

export const Sidebar: React.FC<SidebarProps> = ({
  activePage,
  onNavigate,
  threatCount = 0,
  hasActiveCase,
}) => {
  const { user, logout } = useAuth();
  const navItems: Array<{
    id: PageId;
    label: string;
    icon: React.ReactNode;
    badge?: string | number;
    badgeColor?: string;
    requiresCase?: boolean;
  }> = [
    {
      id: 'dashboard',
      label: 'Dashboard',
      icon: <LayoutDashboard className="w-4 h-4" />,
    },
    {
      id: 'new',
      label: 'New Investigation',
      icon: <UploadCloud className="w-4 h-4" />,
    },
    {
      id: 'results',
      label: 'Memory Results',
      icon: <Binary className="w-4 h-4" />,
      requiresCase: true,
    },
    {
      id: 'processes',
      label: 'Process Analysis',
      icon: <Cpu className="w-4 h-4" />,
      requiresCase: true,
    },
    {
      id: 'network',
      label: 'Network Analysis',
      icon: <Network className="w-4 h-4" />,
      requiresCase: true,
    },
    {
      id: 'threats',
      label: 'Threat Findings',
      icon: <AlertTriangle className="w-4 h-4" />,
      badge: threatCount > 0 ? threatCount : undefined,
      badgeColor: 'bg-red-500/20 text-red-400 border border-red-500/40',
      requiresCase: true,
    },
    {
      id: 'history',
      label: 'Investigation History',
      icon: <History className="w-4 h-4" />,
    },
    {
      id: 'report',
      label: 'Forensic Report',
      icon: <FileText className="w-4 h-4" />,
      requiresCase: true,
    },
  ];

  return (
    <aside className="w-64 border-r border-slate-200 bg-white flex flex-col shrink-0 shadow-xs">
      <div className="p-4 border-b border-slate-200">
        <span className="text-[11px] font-mono uppercase tracking-wider text-slate-500 font-semibold">
          Investigation Modules
        </span>
      </div>

      <nav className="flex-1 px-3 py-4 space-y-1 overflow-y-auto">
        {navItems.map((item) => {
          const isActive = activePage === item.id;
          const isDimmed = item.requiresCase && !hasActiveCase;

          return (
            <button
              key={item.id}
              onClick={() => onNavigate(item.id)}
              className={`w-full flex items-center justify-between px-3 py-2.5 rounded-lg text-sm font-medium transition-all ${
                isActive
                  ? 'bg-cyan-50 text-cyan-800 border-l-4 border-cyan-600 pl-2.5 font-semibold'
                  : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
              } ${isDimmed ? 'opacity-60' : ''}`}
            >
              <div className="flex items-center space-x-3">
                <span className={isActive ? 'text-cyan-600' : 'text-slate-400'}>
                  {item.icon}
                </span>
                <span className="truncate">{item.label}</span>
              </div>

              {item.badge !== undefined && (
                <span
                  className={`text-[11px] font-mono px-2 py-0.5 rounded-full ${
                    item.badgeColor || 'bg-cyan-100 text-cyan-800 border border-cyan-200 font-medium'
                  }`}
                >
                  {item.badge}
                </span>
              )}
            </button>
          );
        })}
      </nav>

      {/* User Session & Logout Panel */}
      {user && (
        <div className="p-3 border-t border-slate-200 bg-slate-50">
          <div className="flex items-center justify-between">
            <div className="flex items-center space-x-2 min-w-0">
              <div className="w-6 h-6 rounded-full bg-cyan-100 border border-cyan-200 flex items-center justify-center text-cyan-700 shrink-0">
                <UserIcon className="w-3.5 h-3.5" />
              </div>
              <div className="truncate">
                <span className="text-slate-800 text-xs font-mono font-medium block truncate leading-tight">
                  {user.full_name}
                </span>
                <span className="text-slate-400 text-[10px] font-mono block truncate leading-tight">
                  {user.email}
                </span>
              </div>
            </div>
            <button
              onClick={() => logout()}
              title="Sign Out"
              className="p-1.5 rounded hover:bg-rose-100 text-slate-400 hover:text-rose-700 transition-colors cursor-pointer"
            >
              <LogOut className="w-4 h-4" />
            </button>
          </div>
        </div>
      )}

      {/* Footer Info Box */}
      <div className="p-4 border-t border-slate-200 bg-slate-50/80">
        <div className="text-[11px] text-slate-500 space-y-1 font-mono">
          <div className="flex justify-between">
            <span>ENGINE:</span>
            <span className="text-cyan-700 font-medium">Volatility 3</span>
          </div>
          <div className="flex justify-between">
            <span>INTEGRITY:</span>
            <span className="text-emerald-700 font-medium">SHA-256 Validated</span>
          </div>
          <div className="flex justify-between">
            <span>RULES:</span>
            <span className="text-slate-700">Explainable MITRE</span>
          </div>
        </div>
      </div>
    </aside>
  );
};
