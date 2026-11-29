import React, { useEffect, useState } from 'react';
import { Shield, Activity, HardDrive, Terminal, User as UserIcon, LogOut } from 'lucide-react';
import type { Investigation } from '../types';
import { useAuth } from '../context/AuthContext';

interface NavbarProps {
  currentInvestigation: Investigation | null;
}

export const Navbar: React.FC<NavbarProps> = ({ currentInvestigation }) => {
  const { user, logout } = useAuth();
  const [currentTime, setCurrentTime] = useState<string>('');

  useEffect(() => {
    const updateTime = () => {
      const now = new Date();
      setCurrentTime(now.toUTCString().replace('GMT', 'UTC'));
    };
    updateTime();
    const interval = setInterval(updateTime, 1000);
    return () => clearInterval(interval);
  }, []);

  return (
    <header className="h-16 border-b border-slate-200 bg-white/95 backdrop-blur-md sticky top-0 z-40 px-6 flex items-center justify-between shadow-xs">
      {/* Brand & System Identifier */}
      <div className="flex items-center space-x-3">
        <div className="p-2 rounded-xl bg-cyan-50 border border-cyan-200 text-cyan-600 shadow-xs">
          <Shield className="w-6 h-6" />
        </div>
        <div>
          <div className="flex items-center space-x-2">
            <span className="font-display font-extrabold text-xl tracking-wider text-slate-900">
              MEMORY<span className="text-cyan-600">GUARD</span>
            </span>
            <span className="text-[10px] tracking-widest font-mono uppercase bg-cyan-50 text-cyan-700 border border-cyan-200 px-2 py-0.5 rounded-full font-semibold">
              FORENSIC v1.0
            </span>
          </div>
          <p className="text-[11px] text-slate-500 font-mono tracking-tight">AI-Assisted Memory Forensics & Threat Detection</p>
        </div>
      </div>

      {/* Center: Active Investigation Context */}
      {currentInvestigation ? (
        <div className="hidden lg:flex items-center space-x-3 px-3 py-1.5 rounded-md bg-slate-50 border border-slate-200">
          <HardDrive className="w-4 h-4 text-cyan-600" />
          <div className="text-xs">
            <span className="text-slate-500 mr-2">ACTIVE CASE:</span>
            <span className="font-semibold text-slate-900 mr-2">{currentInvestigation.case_name}</span>
            <span className="font-mono text-cyan-800 text-[11px] bg-cyan-100 px-1.5 py-0.5 rounded border border-cyan-200 font-medium">
              {currentInvestigation.case_id}
            </span>
          </div>
        </div>
      ) : (
        <div className="hidden lg:flex items-center space-x-2 text-xs text-slate-400 font-mono">
          <Terminal className="w-3.5 h-3.5 text-slate-400" />
          <span>NO CASE LOADED • STANDBY MODE</span>
        </div>
      )}

      {/* Right: User Profile, Engine Status & Logout */}
      <div className="flex items-center space-x-4">
        <div className="hidden md:flex items-center space-x-2 text-xs font-mono">
          <div className="flex items-center space-x-1.5 text-emerald-700 bg-emerald-50 border border-emerald-200 px-2.5 py-1 rounded-full font-medium">
            <span className="w-2 h-2 rounded-full bg-emerald-500 animate-pulse"></span>
            <span>VOLATILITY 3 READY</span>
          </div>
        </div>

        <div className="hidden xl:flex items-center space-x-2 text-slate-500 text-xs font-mono border-l border-slate-200 pl-4">
          <Activity className="w-3.5 h-3.5 text-cyan-600" />
          <span>{currentTime || 'SYNCHRONIZING...'}</span>
        </div>

        {/* User Identity & Logout Button */}
        {user && (
          <div className="flex items-center space-x-3 border-l border-slate-200 pl-4">
            <div className="flex items-center space-x-2 text-xs font-mono">
              <div className="w-7 h-7 rounded-full bg-cyan-100 border border-cyan-200 flex items-center justify-center text-cyan-700">
                <UserIcon className="w-4 h-4" />
              </div>
              <div className="hidden sm:block text-left">
                <span className="text-slate-800 font-medium block truncate max-w-[130px] leading-tight">
                  {user.full_name}
                </span>
                <span className="text-slate-400 text-[10px] block truncate max-w-[130px] leading-tight">
                  {user.email}
                </span>
              </div>
            </div>

            <button
              onClick={() => logout()}
              title="Sign Out"
              className="flex items-center space-x-1 px-2.5 py-1.5 rounded-lg bg-rose-50 hover:bg-rose-100 border border-rose-200 text-rose-700 hover:text-rose-800 text-xs font-mono transition-all cursor-pointer font-medium"
            >
              <LogOut className="w-3.5 h-3.5" />
              <span className="hidden sm:inline">Logout</span>
            </button>
          </div>
        )}
      </div>
    </header>
  );
};
