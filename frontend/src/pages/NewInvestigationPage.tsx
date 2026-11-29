import React, { useState, useRef, useEffect } from 'react';
import {
  UploadCloud,
  FileCheck,
  AlertCircle,
  ShieldCheck,
  Play,
  CheckCircle2,
  HardDrive,
  FileText,
  User,
  Info,
  Clock,
  Cpu,
} from 'lucide-react';
import { api } from '../services/api';
import { useAuth } from '../context/AuthContext';
import type { Investigation } from '../types';
import type { PageId } from '../components/Sidebar';

interface NewInvestigationPageProps {
  onInvestigationCreated: (inv: Investigation, autoStartAnalysis?: boolean) => void;
  onNavigate: (page: PageId) => void;
}

export const NewInvestigationPage: React.FC<NewInvestigationPageProps> = ({
  onInvestigationCreated,
  onNavigate,
}) => {
  const { user } = useAuth();
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [caseName, setCaseName] = useState('');
  const [investigator, setInvestigator] = useState('');
  const [description, setDescription] = useState('');
  const [autoStart, setAutoStart] = useState(true);

  // Pre-fill investigator from logged in user if available
  useEffect(() => {
    if (user?.full_name && !investigator) {
      setInvestigator(user.full_name);
    } else if (user?.email && !investigator) {
      setInvestigator(user.email.split('@')[0]);
    }
  }, [user]);

  // Upload state
  const [uploading, setUploading] = useState(false);
  const [uploadProgress, setUploadProgress] = useState(0);
  const [uploadedBytes, setUploadedBytes] = useState(0);
  const [totalBytes, setTotalBytes] = useState(0);
  const [hashingStatus, setHashingStatus] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [successInvestigation, setSuccessInvestigation] = useState<Investigation | null>(null);
  const [liveCapturing, setLiveCapturing] = useState(false);

  const handleCaptureLiveMemory = async () => {
    try {
      setLiveCapturing(true);
      setErrorMessage(null);
      const inv = await api.captureLiveMemory(caseName || undefined, investigator || undefined);
      onInvestigationCreated(inv, false);
      onNavigate('results');
    } catch (err: any) {
      setErrorMessage(err?.response?.data?.detail || err.message || 'Failed to capture live memory');
    } finally {
      setLiveCapturing(false);
    }
  };

  const fileInputRef = useRef<HTMLInputElement>(null);

  const ALLOWED_EXTENSIONS = ['.raw', '.dmp', '.vmem', '.bin', '.img', '.mem', '.dd', '.pdf', '.exe'];

  const validateAndSetFile = (file: File) => {
    setErrorMessage(null);
    const ext = '.' + file.name.split('.').pop()?.toLowerCase();
    if (!ALLOWED_EXTENSIONS.includes(ext)) {
      setErrorMessage(
        `Invalid file format "${ext}". MemoryGuard strictly accepts Windows memory dump extensions: ${ALLOWED_EXTENSIONS.join(', ')}`
      );
      return;
    }

    // Size limit check (10GB)
    const MAX_SIZE = 10 * 1024 * 1024 * 1024;
    if (file.size > MAX_SIZE) {
      setErrorMessage(`File exceeds 10 GB limit. Selected file size: ${(file.size / (1024 * 1024 * 1024)).toFixed(2)} GB.`);
      return;
    }

    setSelectedFile(file);
    if (!caseName) {
      // Suggest case name from file
      const baseName = file.name.replace(/\.[^/.]+$/, '').replace(/[^a-zA-Z0-9_-]/g, '_');
      setCaseName(`CASE_${baseName.toUpperCase()}`);
    }
  };

  const handleDragOver = (e: React.DragEvent) => {
    e.preventDefault();
  };

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      validateAndSetFile(e.dataTransfer.files[0]);
    }
  };

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files && e.target.files[0]) {
      validateAndSetFile(e.target.files[0]);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedFile) {
      setErrorMessage('Please select or browse for a Windows memory dump file first.');
      fileInputRef.current?.click();
      return;
    }
    
    // Auto-generate caseName or investigator if user hasn't typed them
    const effectiveCaseName = caseName.trim() || `CASE_${selectedFile.name.replace(/\.[^/.]+$/, '').toUpperCase().replace(/[^A-Z0-9_]/g, '_')}`;
    const effectiveInvestigator = investigator.trim() || user?.full_name || user?.email?.split('@')[0] || 'Forensic_Examiner';

    if (!caseName.trim()) {
      setCaseName(effectiveCaseName);
    }
    if (!investigator.trim()) {
      setInvestigator(effectiveInvestigator);
    }

    setErrorMessage(null);
    setUploading(true);
    setUploadProgress(0);
    setHashingStatus('Streaming dump to secure vault & computing SHA-256 inline...');

    try {
      const inv = await api.uploadMemoryDump(
        selectedFile,
        effectiveCaseName,
        effectiveInvestigator,
        description.trim(),
        (percent, loaded, total) => {
          setUploadProgress(percent);
          setUploadedBytes(loaded);
          setTotalBytes(total);
          if (percent === 100) {
            setHashingStatus('Finalizing cryptographic hash verification & persisting case in SQLite...');
          }
        }
      );

      setSuccessInvestigation(inv);
      setUploading(false);

      if (autoStart) {
        // Automatically trigger background analysis
        try {
          await api.startAnalysis(inv.id);
        } catch (startErr) {
          console.error('Failed to trigger auto-analysis:', startErr);
        }
      }

      onInvestigationCreated(inv, autoStart);
    } catch (err: any) {
      console.error('Upload failure:', err);
      setUploading(false);
      setHashingStatus(null);
      setErrorMessage(
        err?.response?.data?.detail || err.message || 'An error occurred during memory dump ingestion.'
      );
    }
  };

  const formatFileSize = (bytes: number) => {
    if (bytes === 0) return '0 MB';
    const mb = bytes / (1024 * 1024);
    if (mb >= 1024) {
      return `${(mb / 1024).toFixed(2)} GB`;
    }
    return `${mb.toFixed(2)} MB`;
  };

  return (
    <div className="max-w-4xl mx-auto space-y-6">
      {/* Page Header */}
      <div className="pb-3 border-b border-slate-200">
        <h1 className="text-2xl font-bold text-slate-900 tracking-tight flex items-center space-x-3">
          <UploadCloud className="w-6 h-6 text-cyan-600" />
          <span>Ingest New Windows Memory Dump</span>
        </h1>
        <p className="text-sm text-slate-600 mt-1">
          Upload forensic raw dumps (.raw, .dmp, .vmem, .bin, .img, .mem, .dd) or perform live physical RAM triage directly from this machine.
        </p>
      </div>

      {/* Option: Live Laptop Memory Triage */}
      <div className="bg-cyan-50 border border-cyan-300 p-5 rounded-xl flex flex-col md:flex-row md:items-center justify-between gap-4 shadow-sm">
        <div className="space-y-1">
          <div className="flex items-center space-x-2 text-cyan-900 font-bold text-sm">
            <Cpu className="w-5 h-5 text-cyan-700" />
            <span>Live Laptop Memory Triage (Real Hardware Analysis)</span>
          </div>
          <p className="text-xs text-slate-700 max-w-xl">
            Analyze your actual laptop's real memory right now. Captures real physical memory metrics, all 200+ active processes, and open network sockets directly from this computer with cryptographic SHA-256 chain of custody.
          </p>
        </div>
        <button
          type="button"
          onClick={handleCaptureLiveMemory}
          disabled={liveCapturing}
          className="flex items-center justify-center space-x-2 px-5 py-2.5 rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white font-bold text-xs tracking-wider uppercase transition-all shadow-md cursor-pointer shrink-0"
        >
          <Cpu className={`w-4 h-4 ${liveCapturing ? 'animate-spin' : ''}`} />
          <span>{liveCapturing ? 'Capturing Laptop RAM...' : '⚡ Capture Live Laptop Memory'}</span>
        </button>
      </div>

      {errorMessage && (
        <div className="p-4 rounded-xl bg-red-50 border border-red-300 text-red-800 text-sm flex items-start space-x-3 shadow-xs">
          <AlertCircle className="w-5 h-5 text-red-600 shrink-0 mt-0.5" />
          <div>
            <span className="font-bold">Notice:</span> {errorMessage}
          </div>
        </div>
      )}

      {successInvestigation ? (
        /* Success State Card */
        <div className="bg-white border border-emerald-300 shadow-sm p-6 rounded-xl space-y-5">
          <div className="flex items-center space-x-3 text-emerald-600">
            <CheckCircle2 className="w-7 h-7" />
            <div>
              <h2 className="text-lg font-bold text-slate-900">Forensic Evidence Successfully Ingested</h2>
              <p className="text-xs text-slate-500 font-mono">Case ID: {successInvestigation.case_id}</p>
            </div>
          </div>

          <div className="bg-slate-50 p-4 rounded-lg border border-slate-200 space-y-2 text-xs font-mono">
            <div className="flex justify-between">
              <span className="text-slate-500">IMAGE NAME:</span>
              <span className="text-slate-900 font-medium">{successInvestigation.file_name}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-slate-500">FILE SIZE:</span>
              <span className="text-slate-900">{formatFileSize(successInvestigation.file_size)}</span>
            </div>
            <div className="flex flex-col sm:flex-row sm:justify-between py-1 border-t border-slate-200">
              <span className="text-slate-500">SHA-256 HASH:</span>
              <span className="text-cyan-700 font-bold select-all tracking-wider break-all">{successInvestigation.sha256_hash}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-slate-500">CHAIN OF CUSTODY:</span>
              <span className="text-emerald-700 font-semibold">Verified by {successInvestigation.investigator}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-slate-500">STATUS:</span>
              <span className="text-cyan-700 font-bold">{autoStart ? 'ANALYSIS INITIATED' : 'UPLOADED (READY)'}</span>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-3 pt-2">
            <button
              onClick={() => onNavigate('results')}
              className="flex items-center space-x-2 px-5 py-2.5 rounded-lg bg-cyan-600 hover:bg-cyan-700 text-white font-semibold text-xs tracking-wider uppercase transition-all shadow-sm cursor-pointer"
            >
              <Play className="w-4 h-4" />
              <span>Go to Memory Analysis Results &rarr;</span>
            </button>
            <button
              onClick={() => {
                setSuccessInvestigation(null);
                setSelectedFile(null);
                setCaseName('');
                setInvestigator(user?.full_name || '');
                setDescription('');
              }}
              className="px-4 py-2.5 rounded-lg bg-white border border-slate-300 text-slate-700 hover:bg-slate-100 text-xs font-mono transition-all cursor-pointer"
            >
              + Ingest Another Dump
            </button>
          </div>
        </div>
      ) : (
        /* Ingestion Form */
        <form onSubmit={handleSubmit} className="space-y-6">
          {/* Dropzone */}
          <div
            onDragOver={handleDragOver}
            onDrop={handleDrop}
            onClick={() => fileInputRef.current?.click()}
            className={`border-2 border-dashed rounded-xl p-8 text-center cursor-pointer transition-all ${
              selectedFile
                ? 'border-cyan-500 bg-cyan-50/60 shadow-xs'
                : 'border-slate-300 hover:border-cyan-500 bg-slate-50/60 hover:bg-cyan-50/20'
            }`}
          >
            <input
              type="file"
              ref={fileInputRef}
              onChange={handleFileChange}
              className="hidden"
              accept=".raw,.dmp,.vmem,.bin,.img,.mem,.dd,.pdf,.exe"
            />

            {selectedFile ? (
              <div className="space-y-3">
                <div className="inline-flex p-3 rounded-full bg-cyan-100 text-cyan-700 border border-cyan-300">
                  <FileCheck className="w-8 h-8" />
                </div>
                <div>
                  <h3 className="text-base font-semibold text-slate-900 font-mono">{selectedFile.name}</h3>
                  <p className="text-xs text-slate-600 mt-1 font-mono">
                    Size: {formatFileSize(selectedFile.size)} • Type: {selectedFile.name.split('.').pop()?.toUpperCase()}
                  </p>
                </div>
                <p className="text-[11px] text-cyan-700 font-semibold font-mono">✓ File selected. Click or drag a different file to replace.</p>
              </div>
            ) : (
              <div className="space-y-3">
                <div className="inline-flex p-3 rounded-full bg-cyan-100 text-cyan-700 border border-cyan-200">
                  <UploadCloud className="w-8 h-8" />
                </div>
                <div>
                  <h3 className="text-base font-semibold text-slate-800">
                    Click here or drag and drop your Windows RAM dump / file
                  </h3>
                  <p className="text-xs text-slate-500 mt-1">
                    Click to browse files from your computer
                  </p>
                </div>
                <div className="flex flex-wrap justify-center gap-1.5 pt-2">
                  {ALLOWED_EXTENSIONS.map((ext) => (
                    <span
                      key={ext}
                      className="px-2 py-0.5 rounded bg-white border border-slate-300 text-slate-700 text-[10px] font-mono shadow-xs"
                    >
                      {ext}
                    </span>
                  ))}
                  <span className="text-[10px] text-slate-500 self-center font-mono ml-2">Up to 10 GB</span>
                </div>
                <p className="text-[11px] text-amber-800 bg-amber-50 border border-amber-200 px-3 py-1.5 rounded-md font-mono pt-1 max-w-lg mx-auto">
                  Notice: MemoryGuard validates cryptographic SHA-256 integrity and executes Volatility 3 kernel reconstruction.
                </p>
              </div>
            )}
          </div>

          {/* Metadata Grid */}
          <div className="bg-white border border-slate-200 shadow-sm p-6 rounded-xl space-y-4">
            <h2 className="text-sm font-semibold text-slate-900 uppercase tracking-wider font-mono flex items-center space-x-2 pb-2 border-b border-slate-200">
              <FileText className="w-4 h-4 text-cyan-600" />
              <span>Investigation Case Metadata</span>
            </h2>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div>
                <label className="block text-xs font-mono font-semibold text-slate-700 mb-1.5">
                  CASE NAME / INCIDENT REF <span className="text-cyan-600">*</span>
                </label>
                <div className="relative">
                  <input
                    type="text"
                    value={caseName}
                    onChange={(e) => setCaseName(e.target.value)}
                    placeholder="e.g. APT29_FINANCIAL_WORKSTATION_01"
                    className="w-full px-3.5 py-2.5 rounded-lg bg-slate-50 border border-slate-300 text-slate-900 text-xs font-mono placeholder:text-slate-400 focus:bg-white focus:outline-none focus:border-cyan-600 focus:ring-1 focus:ring-cyan-600 transition-colors shadow-xs"
                  />
                  <HardDrive className="w-4 h-4 text-slate-400 absolute right-3 top-2.5" />
                </div>
              </div>

              <div>
                <label className="block text-xs font-mono font-semibold text-slate-700 mb-1.5">
                  LEAD FORENSIC INVESTIGATOR <span className="text-cyan-600">*</span>
                </label>
                <div className="relative">
                  <input
                    type="text"
                    value={investigator}
                    onChange={(e) => setInvestigator(e.target.value)}
                    placeholder="e.g. Detective Sarah / Cyber DFIR Specialist"
                    className="w-full px-3.5 py-2.5 rounded-lg bg-slate-50 border border-slate-300 text-slate-900 text-xs font-mono placeholder:text-slate-400 focus:bg-white focus:outline-none focus:border-cyan-600 focus:ring-1 focus:ring-cyan-600 transition-colors shadow-xs"
                  />
                  <User className="w-4 h-4 text-slate-400 absolute right-3 top-2.5" />
                </div>
              </div>
            </div>

            <div>
              <label className="block text-xs font-mono font-semibold text-slate-700 mb-1.5">
                INVESTIGATION SCOPE & INCIDENT NOTES
              </label>
              <textarea
                rows={3}
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                placeholder="Details of suspected compromise, endpoint telemetry, acquisition circumstances..."
                className="w-full px-3.5 py-2.5 rounded-lg bg-slate-50 border border-slate-300 text-slate-900 text-xs placeholder:text-slate-400 focus:bg-white focus:outline-none focus:border-cyan-600 focus:ring-1 focus:ring-cyan-600 transition-colors shadow-xs"
              />
            </div>

            {/* Checkbox: Auto-Start Analysis */}
            <div className="pt-2 flex items-center space-x-3">
              <input
                type="checkbox"
                id="autoStart"
                checked={autoStart}
                onChange={(e) => setAutoStart(e.target.checked)}
                className="w-4 h-4 rounded border-slate-300 text-cyan-600 focus:ring-cyan-500 cursor-pointer"
              />
              <label htmlFor="autoStart" className="text-xs text-slate-700 cursor-pointer font-medium">
                Automatically execute Volatility 3 plugins (info, pslist, pstree, cmdline, netscan, malfind) upon upload
              </label>
            </div>
          </div>

          {/* Upload Progress Bar if Uploading */}
          {uploading && (
            <div className="bg-white border border-slate-200 shadow-sm p-5 rounded-xl space-y-3">
              <div className="flex justify-between text-xs font-mono">
                <span className="text-cyan-700 font-semibold flex items-center space-x-1.5">
                  <Clock className="w-3.5 h-3.5 animate-spin" />
                  <span>{hashingStatus || 'Uploading memory dump...'}</span>
                </span>
                <span className="text-slate-900 font-bold">{uploadProgress}%</span>
              </div>

              <div className="w-full bg-slate-100 h-2.5 rounded-full overflow-hidden border border-slate-200">
                <div
                  className="bg-cyan-600 h-full transition-all duration-200"
                  style={{ width: `${uploadProgress}%` }}
                ></div>
              </div>

              <div className="flex justify-between text-[11px] text-slate-500 font-mono">
                <span>Transferred: {formatFileSize(uploadedBytes)} / {formatFileSize(totalBytes)}</span>
                <span className="text-emerald-700 font-semibold">SHA-256 Stream Hash Active</span>
              </div>
            </div>
          )}

          {/* Action Buttons */}
          <div className="flex justify-end space-x-3">
            <button
              type="button"
              disabled={uploading}
              onClick={() => onNavigate('dashboard')}
              className="px-4 py-2.5 rounded-lg bg-white border border-slate-300 text-slate-700 hover:bg-slate-100 text-xs font-mono transition-all cursor-pointer shadow-xs"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={uploading}
              className={`flex items-center space-x-2 px-6 py-2.5 rounded-lg text-white font-bold text-xs tracking-wider uppercase transition-all shadow-sm ${
                uploading
                  ? 'bg-cyan-400 cursor-wait opacity-80'
                  : 'bg-cyan-600 hover:bg-cyan-700 active:scale-95 cursor-pointer hover:shadow-md'
              }`}
            >
              <ShieldCheck className="w-4 h-4" />
              <span>{uploading ? 'Processing Dump...' : 'Ingest & Verify Integrity'}</span>
            </button>
          </div>
        </form>
      )}
    </div>
  );
};
