import axios, { type AxiosProgressEvent } from 'axios';
import type {
  User,
  AuthResponse,
  Investigation,
  DashboardMetrics,
  ProcessItem,
  NetworkItem,
  ThreatItem,
} from '../types';

const API_BASE_URL = '/api/v1';

const apiClient = axios.create({
  baseURL: API_BASE_URL,
  headers: {
    'Accept': 'application/json',
  },
  withCredentials: true, // Enable transmission of HTTP-only session cookies
});

export const api = {
  // Authentication
  async register(full_name: string, email: string, password: string): Promise<AuthResponse> {
    const res = await apiClient.post<AuthResponse>('/auth/register', { full_name, email, password });
    return res.data;
  },

  async login(email: string, password: string): Promise<AuthResponse> {
    const res = await apiClient.post<AuthResponse>('/auth/login', { email, password });
    return res.data;
  },

  async getMe(): Promise<User> {
    const res = await apiClient.get<User>('/auth/me');
    return res.data;
  },

  async logout(): Promise<{ message: string }> {
    const res = await apiClient.post<{ message: string }>('/auth/logout');
    return res.data;
  },

  // Dashboard
  async getDashboardMetrics(): Promise<DashboardMetrics> {
    const res = await apiClient.get<DashboardMetrics>('/dashboard/metrics');
    return res.data;
  },

  async getLiveTelemetry(): Promise<any> {
    const res = await apiClient.get('/dashboard/live-telemetry');
    return res.data;
  },

  // Investigations
  async getInvestigations(params?: { search?: string; status_filter?: string }): Promise<Investigation[]> {
    const res = await apiClient.get<Investigation[]>('/investigations', { params });
    return res.data;
  },

  async getInvestigation(id: number): Promise<Investigation & { jobs: any[] }> {
    const res = await apiClient.get(`/investigations/${id}`);
    return res.data;
  },

  async deleteInvestigation(id: number): Promise<void> {
    await apiClient.delete(`/investigations/${id}`);
  },

  async verifyInvestigationHash(id: number): Promise<Investigation> {
    const res = await apiClient.post<Investigation>(`/investigations/${id}/verify-hash`);
    return res.data;
  },

  // File Upload with real-time streaming progress
  async uploadMemoryDump(
    file: File,
    caseName: string,
    investigator: string,
    description: string,
    onProgress?: (progressPercent: number, loadedBytes: number, totalBytes: number) => void
  ): Promise<Investigation> {
    const formData = new FormData();
    formData.append('file', file);
    formData.append('case_name', caseName);
    formData.append('investigator', investigator);
    if (description) {
      formData.append('description', description);
    }

    const res = await apiClient.post<Investigation>('/investigations/upload', formData, {
      headers: {
        'Content-Type': 'multipart/form-data',
      },
      onUploadProgress: (progressEvent: AxiosProgressEvent) => {
        if (progressEvent.total && onProgress) {
          const percent = Math.round((progressEvent.loaded * 100) / progressEvent.total);
          onProgress(percent, progressEvent.loaded, progressEvent.total);
        }
      },
    });
    return res.data;
  },

  // Analysis Lifecycle
  async startAnalysis(investigationId: number): Promise<{ message: string; status: string }> {
    const res = await apiClient.post(`/analysis/${investigationId}/start`);
    return res.data;
  },

  async loadDemoData(investigationId: number): Promise<any> {
    const res = await apiClient.post(`/analysis/${investigationId}/load-demo-data`);
    return res.data;
  },

  async captureLiveMemory(caseName?: string, investigator?: string): Promise<Investigation> {
    const res = await apiClient.post<Investigation>('/investigations/live-triage', {
      case_name: caseName || 'LIVE_LAPTOP_RAM_CAPTURE',
      investigator: investigator || 'Live Memory Triage',
      description: 'Physical RAM triage captured directly from host hardware.',
    });
    return res.data;
  },

  async getAnalysisStatus(investigationId: number): Promise<any> {
    const res = await apiClient.get(`/analysis/${investigationId}/status`);
    return res.data;
  },

  // Artifact Extractors
  async getProcesses(investigationId: number, search?: string): Promise<{ count: number; processes: ProcessItem[] }> {
    const res = await apiClient.get(`/investigations/${investigationId}/processes`, { params: { search } });
    return res.data;
  },

  async getProcessTree(investigationId: number): Promise<{ tree: ProcessItem[] }> {
    const res = await apiClient.get(`/investigations/${investigationId}/processes/tree`);
    return res.data;
  },

  async getMalfind(investigationId: number): Promise<{ count: number; malfind: any[] }> {
    const res = await apiClient.get(`/investigations/${investigationId}/malfind`);
    return res.data;
  },

  async getNetworkConnections(
    investigationId: number,
    search?: string,
    protocol?: string
  ): Promise<{ count: number; connections: NetworkItem[] }> {
    const res = await apiClient.get(`/investigations/${investigationId}/network`, {
      params: { search, protocol },
    });
    return res.data;
  },

  async getThreats(
    investigationId: number,
    params?: { severity?: string; category?: string; pid?: number; search?: string }
  ): Promise<{
    count: number;
    risk_score: number;
    risk_level: string;
    threats: ThreatItem[];
  }> {
    const res = await apiClient.get(`/investigations/${investigationId}/threats`, { params });
    return res.data;
  },

  async getThreatsSummary(investigationId: number): Promise<any> {
    const res = await apiClient.get(`/investigations/${investigationId}/threats/summary`);
    return res.data;
  },

  async triggerThreatDetection(investigationId: number): Promise<any> {
    const res = await apiClient.post(`/investigations/${investigationId}/threats/detect`);
    return res.data;
  },

  async getProcessThreats(investigationId: number, pid: number): Promise<{ count: number; threats: ThreatItem[] }> {
    const res = await apiClient.get(`/investigations/${investigationId}/processes/${pid}/threats`);
    return res.data;
  },

  // Reports
  async getReportSummary(investigationId: number): Promise<any> {
    const res = await apiClient.get(`/investigations/${investigationId}/reports/summary`);
    return res.data;
  },

  getReportPdfDownloadUrl(investigationId: number): string {
    return `${API_BASE_URL}/investigations/${investigationId}/reports/pdf`;
  },
};
