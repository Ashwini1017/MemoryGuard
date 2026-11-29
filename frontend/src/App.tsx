import React, { useState, useEffect } from 'react';
import { AuthProvider, useAuth } from './context/AuthContext';
import { LoginPage } from './pages/LoginPage';
import { RegisterPage } from './pages/RegisterPage';
import { Navbar } from './components/Navbar';
import { Sidebar, type PageId } from './components/Sidebar';
import { DashboardPage } from './pages/DashboardPage';
import { NewInvestigationPage } from './pages/NewInvestigationPage';
import { MemoryAnalysisResultsPage } from './pages/MemoryAnalysisResultsPage';
import { ProcessAnalysisPage } from './pages/ProcessAnalysisPage';
import { NetworkAnalysisPage } from './pages/NetworkAnalysisPage';
import { ThreatFindingsPage } from './pages/ThreatFindingsPage';
import { InvestigationHistoryPage } from './pages/InvestigationHistoryPage';
import { ReportViewPage } from './pages/ReportViewPage';
import { api } from './services/api';
import type { Investigation } from './types';
import { Shield } from 'lucide-react';

const MainApp: React.FC = () => {
  const { user, loading } = useAuth();
  const [authView, setAuthView] = useState<'login' | 'register'>('login');
  const [activePage, setActivePage] = useState<PageId>('dashboard');
  const [currentInvestigation, setCurrentInvestigation] = useState<Investigation | null>(null);

  // Load latest case when user is authenticated
  useEffect(() => {
    if (!user) {
      setCurrentInvestigation(null);
      return;
    }
    const loadLatestCase = async () => {
      try {
        const cases = await api.getInvestigations({ status_filter: undefined });
        if (cases && cases.length > 0) {
          setCurrentInvestigation(cases[0]);
        } else {
          setCurrentInvestigation(null);
        }
      } catch (err) {
        console.warn('Initial case sync:', err);
      }
    };
    loadLatestCase();
  }, [user]);

  // Loading spinner during initial session check
  if (loading) {
    return (
      <div className="min-h-screen bg-slate-50 flex flex-col items-center justify-center space-y-4 font-mono">
        <div className="p-3.5 rounded-2xl bg-white border border-slate-200 shadow-md shadow-cyan-600/10 animate-pulse">
          <Shield className="w-10 h-10 text-cyan-600" />
        </div>
        <div className="text-sm text-cyan-700 font-semibold tracking-wider flex items-center space-x-2">
          <div className="w-4 h-4 border-2 border-cyan-600 border-t-transparent rounded-full animate-spin" />
          <span>INITIALIZING MEMORYGUARD FORENSIC ENGINE...</span>
        </div>
        <p className="text-xs text-slate-500">Validating cryptographic credentials</p>
      </div>
    );
  }

  // If not authenticated, display Login or Register
  if (!user) {
    if (authView === 'register') {
      return <RegisterPage onNavigateToLogin={() => setAuthView('login')} />;
    }
    return <LoginPage onNavigateToRegister={() => setAuthView('register')} />;
  }

  const handleSelectCase = (inv: Investigation, targetPage: PageId = 'results') => {
    setCurrentInvestigation(inv);
    setActivePage(targetPage);
  };

  const handleInvestigationCreated = (inv: Investigation, autoStartAnalysis: boolean = true) => {
    setCurrentInvestigation(inv);
    if (autoStartAnalysis) {
      setActivePage('results');
    } else {
      setActivePage('dashboard');
    }
  };

  const handleInvestigationUpdated = (updated: Investigation) => {
    setCurrentInvestigation(updated);
  };

  const renderActivePage = () => {
    switch (activePage) {
      case 'dashboard':
        return (
          <DashboardPage
            onSelectCase={handleSelectCase}
            onNavigate={setActivePage}
          />
        );
      case 'new':
        return (
          <NewInvestigationPage
            onInvestigationCreated={handleInvestigationCreated}
            onNavigate={setActivePage}
          />
        );
      case 'results':
        return (
          <MemoryAnalysisResultsPage
            investigation={currentInvestigation}
            onNavigate={setActivePage}
            onInvestigationUpdated={handleInvestigationUpdated}
          />
        );
      case 'processes':
        return (
          <ProcessAnalysisPage
            investigation={currentInvestigation}
            onNavigate={setActivePage}
          />
        );
      case 'network':
        return (
          <NetworkAnalysisPage
            investigation={currentInvestigation}
            onNavigate={setActivePage}
          />
        );
      case 'threats':
        return (
          <ThreatFindingsPage
            investigation={currentInvestigation}
            onNavigate={setActivePage}
          />
        );
      case 'history':
        return (
          <InvestigationHistoryPage
            onSelectCase={handleSelectCase}
            onNavigate={setActivePage}
            currentCaseId={currentInvestigation?.case_id}
          />
        );
      case 'report':
        return (
          <ReportViewPage
            investigation={currentInvestigation}
            onNavigate={setActivePage}
          />
        );
      default:
        return (
          <DashboardPage
            onSelectCase={handleSelectCase}
            onNavigate={setActivePage}
          />
        );
    }
  };

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 flex flex-col font-sans selection:bg-cyan-500 selection:text-white">
      {/* Top Navbar */}
      <Navbar currentInvestigation={currentInvestigation} />

      {/* Main App Workspace */}
      <div className="flex-1 flex overflow-hidden">
        {/* Left Forensic Navigation Sidebar */}
        <Sidebar
          activePage={activePage}
          onNavigate={setActivePage}
          threatCount={currentInvestigation?.total_threats || 0}
          hasActiveCase={!!currentInvestigation}
        />

        {/* Center Main View Area */}
        <main className="flex-1 overflow-y-auto p-6 md:p-8 bg-slate-50">
          {renderActivePage()}
        </main>
      </div>
    </div>
  );
};

export const App: React.FC = () => {
  return (
    <AuthProvider>
      <MainApp />
    </AuthProvider>
  );
};

export default App;
