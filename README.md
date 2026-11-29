# MemoryGuard: AI-Assisted Memory Forensics & Threat Detection System
**B.Tech CSE Major Project (Final Year)**  
**Specialization:** Digital Forensics, Memory Analysis, Threat Detection & Cyber Defense  

---

## 🛡️ Project Overview
**MemoryGuard** is a web-based digital forensic investigation platform designed to ingest volatile physical memory (RAM) dumps, extract critical forensic artifacts using **Volatility 3**, detect suspicious activity using transparent and explainable heuristic detection rules mapped to **MITRE ATT&CK**, calculate a multi-vector risk score (0–100), and generate verifiable digital forensic reports with SHA-256 chain-of-custody integrity verification.

---

## 🏛️ System Architecture

```
MemoryGuard/
├── backend/                  # Python 3.14 + FastAPI Core
│   ├── app/
│   │   ├── api/endpoints/    # RESTful API Endpoints
│   │   │   ├── analysis.py       # Volatility 3 Execution & Progress Polling
│   │   │   ├── dashboard.py      # Aggregated Metrics & Risk Distributions
│   │   │   ├── investigations.py # Ingestion, Streaming Hash & SQLite Store
│   │   │   ├── network.py        # NetScan Sockets Artifact Retrieval
│   │   │   ├── processes.py      # PsList, PsScan, PsTree & Malfind Retrieval
│   │   │   ├── reports.py        # ReportLab PDF Generation & Summary
│   │   │   └── threats.py        # Explainable MITRE Findings & Correlation
│   │   ├── core/             # Configuration, Database Engine & Logging
│   │   ├── models/           # SQLAlchemy Database Entities (Investigation, Job, Artifact)
│   │   ├── schemas/          # Pydantic Request/Response Data Validation
│   │   ├── services/         # Core Forensic Services
│   │   │   ├── file_storage.py       # Multi-gigabyte File Streaming
│   │   │   ├── hasher.py             # Streaming SHA-256 Hasher
│   │   │   ├── report_generator.py   # Two-Pass NumberedCanvas PDF Generator
│   │   │   ├── rules_engine.py       # 18 Explainable Detection Rules & Correlation
│   │   │   └── volatility_runner.py  # Volatility 3 CLI & JSON TreeGrid Parser
│   │   └── main.py           # FastAPI Application Entrypoint
│   └── test_*.py             # Automated QA Test Suites (Days 1, 2, 3, 4 E2E)
├── frontend/                 # React 19 + TypeScript + Vite + Tailwind CSS
│   ├── src/
│   │   ├── components/       # Navbar, Sidebar, StatusBadge, HashBadge
│   │   ├── pages/            # 8 Forensic Investigation Pages
│   │   │   ├── DashboardPage.tsx
│   │   │   ├── NewInvestigationPage.tsx
│   │   │   ├── MemoryAnalysisResultsPage.tsx
│   │   │   ├── ProcessAnalysisPage.tsx (PsList, PsTree, Malfind tabs)
│   │   │   ├── NetworkAnalysisPage.tsx
│   │   │   ├── ThreatFindingsPage.tsx (Risk Widget, Filters, Explanations)
│   │   │   ├── InvestigationHistoryPage.tsx (Search, Risk Scores, PDF Downloads)
│   │   │   └── ReportViewPage.tsx (In-Browser Certificate & One-Click PDF)
│   │   ├── services/         # Axios API Client
│   │   └── types/            # TypeScript Interface Definitions
├── DEMO_GUIDE.md             # Complete Viva & College Demo Guide (5-min Script + Q&A)
├── DEVELOPMENT_LOG.md        # Comprehensive Engineering Log (Days 1–4)
└── README.md
```

---

## 🚀 Quick Start Guide

### Prerequisites
- **Python 3.10+** (Python 3.14.0 tested and active)
- **Node.js v18+** (Node v24.11.0 tested and active)
- **Volatility 3** (Installed via pip, `vol.exe` configured)

### 1. Start the FastAPI Backend (Port 8000)
```powershell
cd backend
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```
- API Health Check: `http://127.0.0.1:8000/api/v1/health`
- Interactive Swagger UI: `http://127.0.0.1:8000/docs`

### 2. Start the React Frontend (Port 5173)
```powershell
cd frontend
npm run dev -- --host 127.0.0.1 --port 5173
```
- Dashboard Access: `http://127.0.0.1:5173`

### 3. Run Automated QA Tests
```powershell
# Pipeline Verification (Day 2)
python backend/test_day2_integration.py

# Threat Detection & Correlation (Day 3)
python backend/test_day3_detection.py

# Complete End-to-End Test Suite (Day 4)
python backend/test_day4_e2e.py
```

---

## 🔍 Core Features Implemented

1. **Memory Dump Ingestion & SHA-256 Verification:**
   - Supported Formats: `.raw`, `.dmp`, `.vmem`, `.bin`, `.img`, `.mem`, `.dd`
   - One-pass streaming SHA-256 calculation guarantees bit-level chain of custody under NIST SP 800-86 and ISO/IEC 27037.
2. **Volatility 3 Automated Pipeline:**
   - Asynchronous background execution of 7 core Windows plugins: `windows.info`, `windows.pslist`, `windows.pstree`, `windows.psscan`, `windows.cmdline`, `windows.netscan`, `windows.malware.malfind`.
   - Real-time progress polling, execution duration logging, and exit code tracking.
3. **Multi-View Process & Memory Inspector:**
   - **PsList & Scan View:** Lists active and carved processes. Cross-references pool tags to detect Direct Kernel Object Manipulation (`DKOM UNLINKED`).
   - **PsTree View:** Renders recursive parent-child hierarchy to detect masquerading and process injection anomalies.
   - **Malfind View:** Highlights unbacked `PAGE_EXECUTE_READWRITE` (RWX) memory regions with disassembly and hexdump telemetry.
4. **Explainable Threat Detection & MITRE ATT&CK Mapping:**
   - 18 transparent heuristic detection rules covering process behavior, shell spawning, suspicious paths, Base64 PowerShell execution, shadow copy deletion, Mimikatz credential dumping, reverse shells, C2 ports, and injected code.
   - Provides exact anomalous evidence, forensic reasoning, and investigator remediation steps for every detection.
5. **Multi-Vector Threat Correlation Engine:**
   - Groups findings by `PID`. When multiple independent attack vectors converge on the same process, synthesizes a high-priority composite threat (`MG-CORR-PID-{pid}`, Risk Score 98).
6. **Mathematical Risk Scoring Model (0–100):**
   - Bounded algorithm combining maximum severity, aggregate impact, category diversity, and rule confidence into calibrated operational tiers (`MINIMAL`, `LOW`, `MODERATE`, `HIGH`, `CRITICAL`).
7. **Official Forensic PDF Report Generation:**
   - ReportLab two-pass `NumberedCanvas` generating professional legal/academic reports with execution matrices, process inventories, MITRE tables, forensic limitations, and digital examiner sign-offs.

---

## 🎓 Academic Defense & Viva Readiness
See [`DEMO_GUIDE.md`](file:///c:/Users/DELL/Desktop/MemoryGuard/DEMO_GUIDE.md) for:
- 5-Minute Live Demonstration Sequence
- 10 Anticipated Examiner Viva Questions & Model Answers
- Scientific defense of explainable heuristics vs. opaque AI black boxes
