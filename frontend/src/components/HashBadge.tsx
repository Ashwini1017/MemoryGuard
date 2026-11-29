import React, { useState } from 'react';
import { Copy, Check, ShieldCheck } from 'lucide-react';

interface HashBadgeProps {
  hash: string;
  truncate?: boolean;
}

export const HashBadge: React.FC<HashBadgeProps> = ({ hash, truncate = true }) => {
  const [copied, setCopied] = useState(false);

  const handleCopy = (e: React.MouseEvent) => {
    e.stopPropagation();
    navigator.clipboard.writeText(hash);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const displayText = truncate
    ? `${hash.substring(0, 10)}...${hash.substring(hash.length - 8)}`
    : hash;

  return (
    <div
      onClick={handleCopy}
      title="Click to copy verified SHA-256 hash"
      className="inline-flex items-center space-x-1.5 px-2.5 py-1 rounded bg-slate-100 border border-slate-300 hover:border-cyan-500 cursor-pointer text-slate-700 hover:text-cyan-700 font-mono text-xs transition-all shadow-xs"
    >
      <ShieldCheck className="w-3.5 h-3.5 text-cyan-600 shrink-0" />
      <span className="select-all tracking-wider font-medium">{displayText}</span>
      <button className="text-slate-400 hover:text-cyan-600 ml-1">
        {copied ? <Check className="w-3 h-3 text-emerald-600" /> : <Copy className="w-3 h-3" />}
      </button>
    </div>
  );
};
