import React from 'react';
import { CheckCircle2, Clock, AlertOctagon, RefreshCw, UploadCloud } from 'lucide-react';

interface StatusBadgeProps {
  status: string;
  size?: 'sm' | 'md';
}

export const StatusBadge: React.FC<StatusBadgeProps> = ({ status, size = 'md' }) => {
  const norm = (status || '').toUpperCase();

  const getStyle = () => {
    switch (norm) {
      case 'COMPLETED':
        return {
          bg: 'bg-emerald-50 text-emerald-700 border-emerald-300',
          icon: <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600" />,
          label: 'COMPLETED',
        };
      case 'ANALYZING':
        return {
          bg: 'bg-cyan-50 text-cyan-700 border-cyan-300',
          icon: <RefreshCw className="w-3.5 h-3.5 text-cyan-600 animate-spin" />,
          label: 'ANALYZING',
        };
      case 'UPLOADED':
        return {
          bg: 'bg-blue-50 text-blue-700 border-blue-300',
          icon: <UploadCloud className="w-3.5 h-3.5 text-blue-600" />,
          label: 'UPLOADED',
        };
      case 'FAILED':
        return {
          bg: 'bg-rose-50 text-rose-700 border-rose-300',
          icon: <AlertOctagon className="w-3.5 h-3.5 text-rose-600" />,
          label: 'FAILED',
        };
      case 'PENDING':
      default:
        return {
          bg: 'bg-slate-100 text-slate-700 border-slate-300',
          icon: <Clock className="w-3.5 h-3.5 text-slate-500" />,
          label: norm || 'PENDING',
        };
    }
  };

  const style = getStyle();
  const padding = size === 'sm' ? 'px-2 py-0.5 text-[10px]' : 'px-2.5 py-1 text-xs';

  return (
    <span
      className={`inline-flex items-center space-x-1.5 font-mono font-medium rounded-full border ${style.bg} ${padding}`}
    >
      {style.icon}
      <span>{style.label}</span>
    </span>
  );
};
