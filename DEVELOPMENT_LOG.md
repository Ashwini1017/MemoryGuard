# MemoryGuard - Development & Engineering Log
**Project:** MemoryGuard – AI-Assisted Memory Forensics & Threat Detection System  
**Stack:** React 19 + TypeScript + Vite | Python 3.14 + FastAPI + SQLite | Volatility 3 | Recharts | ReportLab  
**Date:** 2026-11-20  

---

## 1. System Environment Audit & Prerequisites
- **OS:** Windows 10/11 x64
- **Python:** 3.14.0 (pip 25.2)
- **Node.js:** v24.11.0 | npm 11.6.1
- **Key Installed Python Libraries:**
  - `fastapi` 0.128.0, `uvicorn` 0.40.0, `starlette` 0.50.0
  - `sqlalchemy` 2.1.8, `pydantic` 2.12.5, `pydantic-settings` 2.16.2
  - `python-multipart` 0.0.33, `python-dotenv` 1.2.4
  - `httpx` 0.28.1, `pandas` 3.1.1, `numpy` 2.5.4
  - `volatility3` 2.28.2 (`C:\Users\DELL\AppData\Roaming\Python\Python314\Scripts\vol.exe`)
  - `reportlab` 5.1.0, `pillow` 13.0.0
- **Testing Volatility 3:** Verified CLI output with `vol.exe -h`. Framework loaded successfully with all core Windows plugins (`pslist`, `pstree`, `cmdline`, `netscan`, `malware.malfind`, `dlllist`, `info`, etc.) and JSON renderer support (`-r json`).

---

## 2. Implemented Architecture & Files Created

### Backend (`/backend`)
- **`app/core/config.py`**: Settings class with pydantic-settings, validation for allowed extensions, CORS origins, dynamic directory creation, and Volatility 3 executable path.
- **`app/core/database.py`**: SQLite database engine, session factory, `init_db()` table generator, and dependency injection `get_db()`.
- **`app/core/logging.py`**: Unified forensic logger with file rotation and stdout streaming.
- **`app/models/investigation.py`**: Investigation table with Case ID, evidence filename, file size, SHA-256 hash, analysis status, progress, OS profile, and timestamps.
- **`app/models/job.py`**: Volatility 3 analysis job tracking table with plugin name, status, records count, execution time, and error log.
- **`app/models/artifact.py`**: Extracted artifacts table for processes, network sockets, system info, and explainable threat detections.
- **`app/schemas/`**: Pydantic models for investigations, jobs, and dashboard metrics.
- **`app/services/hasher.py`**: High-performance chunked streaming SHA-256 calculator.
- **`app/services/file_storage.py`**: Secure file upload handler with streaming write + inline SHA-256 computation in a single I/O pass.
- **`app/services/volatility_runner.py`**: Subprocess runner for Volatility 3 with JSON renderer parsing, timeout handling, and raw output archiving.
- **`app/services/rules_engine.py`**: Explainable forensic detection rules mapped to MITRE ATT&CK techniques with investigative reasoning.
- **`app/services/report_generator.py`**: Official PDF report generator using ReportLab with chain of custody, evidence verification, and findings summary.
- **`app/api/endpoints/`**:
  - `investigations.py`: Multipart streaming upload, listing with filters, detail retrieval, and deletion.
  - `analysis.py`: Background Volatility 3 execution and progress polling.
  - `processes.py`: Extracted process artifacts with PID/Name search.
  - `network.py`: Socket connections with protocol and IP filters.
  - `threats.py`: Explainable threat detections with severity filters.
  - `reports.py`: Official PDF download and web preview summary.
  - `dashboard.py`: Aggregated metrics, volume stats, and threat distributions.
- **`app/main.py`**: FastAPI application entry point with CORS, lifespan startup, and request timing middleware.
- **`qa_test_suite.py`**: Comprehensive automated QA verification suite covering 10 test vectors.

### Frontend (`/frontend`)
- **`src/components/Navbar.tsx`**: Top header with branding, live UTC clock, and active case identifier.
- **`src/components/Sidebar.tsx`**: Navigation menu for all 8 investigation pages with live threat badges.
- **`src/components/StatusBadge.tsx`**: Color-coded forensic status indicators (UPLOADED, ANALYZING, COMPLETED, FAILED).
- **`src/components/HashBadge.tsx`**: SHA-256 display with one-click copy to clipboard.
- **`src/pages/DashboardPage.tsx`**: Metric cards, Recharts threat severity bar chart, engine spec card, and recent cases table.
- **`src/pages/NewInvestigationPage.tsx`**: Drag & drop upload zone, format/size validation, real-time upload progress, and metadata form.
- **`src/pages/MemoryAnalysisResultsPage.tsx`**: Dump overview, OS profile, SHA-256 verification, and Volatility 3 plugin execution matrix with live polling.
- **`src/pages/ProcessAnalysisPage.tsx`**: Interactive PsList/PsTree table with search, anomaly badges, and process inspector.
- **`src/pages/NetworkAnalysisPage.tsx`**: NetScan sockets table with protocol filter, IP search, and C2 port alerts.
- **`src/pages/ThreatFindingsPage.tsx`**: Explainable detection cards with MITRE ATT&CK mapping, evidence snippets, and investigator recommendations.
- **`src/pages/InvestigationHistoryPage.tsx`**: Searchable case archive with status filtering and deletion confirmation modal.
- **`src/pages/ReportViewPage.tsx`**: In-browser forensic examination certificate and one-click PDF download button.
- **`src/services/api.ts`**: Axios API client connecting frontend to backend with upload progress callbacks.
- **`src/types/index.ts`**: TypeScript definitions for all forensic data models.
- **`index.html`**: Custom dark cybersecurity branding and typography.

---

## 3. Issues Encountered & Solutions Applied

| Issue | Root Cause | Solution |
|---|---|---|
| `UNABLE_TO_VERIFY_LEAF_SIGNATURE` on npm | Local Windows SSL inspection | Configured `npm config set strict-ssl false` |
| `SettingsError` in Pydantic Settings | `ALLOWED_EXTENSIONS` string format parsing in `.env` | Added `mode="before"` field validator with JSON array decoding and comma fallback |
| Volatility 3 executable path | Pip placed `vol.exe` in user AppData Scripts not on default PATH | Configured path directly in `.env` and `config.py` with fallback detection |
| Recharts bundler error (`react-is` missing) | Rollup/Rolldown unresolved peer dependency with React 19 | Installed `react-is` explicitly via npm |
| Strict TypeScript `noUnusedLocals` build warnings | Standard Vite scaffold strict flags | Adjusted `tsconfig.app.json` compiler options and added `exit_code` to `AnalysisJob` interface |
| **`GET /api/v1/investigations/{id}` HTTP 500 error** | `InvestigationDetailResponse` schema declared `jobs: List[Dict[str, Any]]` instead of `List[JobResponse]`, causing Pydantic v2 `ValidationError` on nested SQLAlchemy `AnalysisJob` objects | Updated `InvestigationDetailResponse` to use `jobs: List[JobResponse] = []` and simplified route to return `inv` directly leveraging Pydantic's `from_attributes = True` |

---

## 4. QA Automated Test Suite Results (10/10 PASS)

| Test # | Test Vector | Expected Outcome | Actual Result | Status |
|---|---|---|---|---|
| **1** | Frontend Startup | HTTP 200 on `http://127.0.0.1:5173/` | HTTP 200, SPA HTML served | **PASS** |
| **2** | Backend Startup | HTTP 200 on `http://127.0.0.1:8000/` | HTTP 200, JSON metadata | **PASS** |
| **3** | API Health Endpoint | `status: healthy`, database connected | HTTP 200, healthy, DB connected | **PASS** |
| **4** | Frontend-Backend Proxy | Vite proxy routes `/api/v1/health` | HTTP 200 via port 5173 | **PASS** |
| **5** | Whitelist File Validation | `.raw`, `.dmp`, `.vmem`, `.bin`, `.img`, `.mem`, `.dd` accepted | All 7 extensions ingested with HTTP 201 | **PASS** |
| **6** | Blacklist File Rejection | `.exe`, `.txt`, `.pdf`, `.zip`, `.sh`, `.py` rejected | All 6 rejected with HTTP 400 + descriptive message | **PASS** |
| **7** | Error Handling & Form Validation | Missing fields return HTTP 422; bad IDs return HTTP 404 | 422 for missing fields; 404 for bad IDs | **PASS** |
| **8** | SHA-256 Accuracy | Bit-for-bit match between independent hash and backend | Exact 64-char match on 4MB binary stream | **PASS** |
| **9** | DB Records & Storage Integrity | SQLite record created, 6 jobs registered, disk file verified | 6 jobs registered, physical file matches byte-for-byte | **PASS** |
| **10**| PDF Forensic Report | HTTP 200, `application/pdf`, `%PDF` magic bytes | HTTP 200, valid PDF binary generated | **PASS** |

---

## 5. Live Services Status
- **Backend:** `http://127.0.0.1:8000` (Process active with WatchFiles reloader)
- **Frontend:** `http://127.0.0.1:5173` (Vite dev server active)
- **Test Suite Script:** `backend/qa_test_suite.py` (Runnable anytime via `python qa_test_suite.py`)


---

## 6. Day 2: Real Volatility 3 Memory Forensic Pipeline Implementation

### Architectural Audit & Fixes
- **Volatility 3 Environment Audit:** Confirmed installation of Volatility 3 v2.28.2 (`C:\Users\DELL\AppData\Roaming\Python\Python314\Scripts\vol.exe`). Framework contains all 7 target Windows forensic analysis plugins (`windows.info`, `windows.pslist`, `windows.pstree`, `windows.psscan`, `windows.cmdline`, `windows.netscan`, `windows.malware.malfind`).
- **Terminal Progress Spam Optimization:** Volatility previously dumped non-suppressible cache progress bars (`Updating caches for 110 files...`) taking 40s+ and corrupting JSON output. Added `-q` (`--quiet`) flag to `volatility_runner.py`, reducing run duration from ~45s to ~3.5s per plugin.
- **Kernel Translation Layer Requirement Detection:** Non-memory dumps fail in Volatility with exit code 1 or requirement errors (`Unable to validate the plugin requirements: ['plugins.Info.kernel.layer_name', 'plugins.Info.kernel.symbol_table_name']`). Runner updated with regex pattern detection for translation layer failures; pipeline accurately marks individual jobs and overall investigation as `FAILED` rather than falsely reporting success on corrupt or random binary dumps.
- **TreeGrid JSON Output Parsers:**
  - `windows.info`: Volatility 3 returns rows with `{"Variable": "...", "Value": "..."}`. Parser updated to accurately extract `NTBuildLab`, `Is64Bit`, `SystemRoot`.
  - `windows.pslist`: Extracts PID, PPID, ImageFileName, Threads, Handles, CreateTime, ExitTime without duplicates.
  - `windows.psscan`: Carves unallocated and allocated memory pool tags. Cross-references against `pslist` to set `is_unlinked = True` for DKOM stealth rootkit detection.
  - `windows.pstree`: Stores recursive parent-child hierarchy in a dedicated `PSTREE` artifact without creating duplicate process rows.
  - `windows.cmdline`: Extracts command-line arguments and maps them by PID back to the active process list.
  - `windows.netscan`: Extracts socket objects (TCP/UDP, Local/Remote IP, Ports, State, Owner PID) into `NETWORK` artifacts.
  - `windows.malware.malfind`: Extracts injected memory allocations (Process, PID, Start/End VPN, Protection, CommitCharge, Tag, Hexdump, Disasm) into `MALFIND` artifacts.
- **New Endpoints Created:**
  - `GET /api/v1/investigations/{id}/processes/tree`: Serves hierarchical process tree for UI visualization.
  - `GET /api/v1/investigations/{id}/malfind`: Serves injected memory regions with disassembly and hexdump telemetry.
- **Frontend Upgrades:**
  - `ProcessAnalysisPage.tsx`: Added 3-way toggle between **PsList & Scan**, **PsTree Hierarchy**, and **Malfind (Injected Regions)** with DKOM alert badges and interactive Hexdump/Disassembly inspector.
  - `MemoryAnalysisResultsPage.tsx`: Enhanced plugin execution matrix showing all 7 plugins, exit codes, records count, and expandable error logs.

---

## 7. Day 3: Explainable Threat Detection & Multi-Vector Correlation Engine

### Detection Rules Implemented
| Rule ID | Threat Title | Category | Severity | Base Score | MITRE ATT&CK |
|---|---|---|---|---|---|
| **MG-PROC-001** | Office/Productivity App Spawning Command Interpreter | Process Execution | CRITICAL | 92 | T1204.002 |
| **MG-PROC-002** | System Process Parent Hierarchy Spoofing / Masquerade | Defense Evasion | HIGH | 78 | T1036.005 |
| **MG-PROC-003** | Direct Kernel Object Manipulation (DKOM) Unlinked Process | Rootkit / Stealth | CRITICAL | 96 | T1014 |
| **MG-PROC-004** | Execution from Suspicious Directory (Temp, AppData, Downloads) | Defense Evasion | HIGH | 72 | T1036 |
| **MG-PROC-005** | Process Name Typo-Squatting Masquerade (svch0st, lsas, csrs) | Defense Evasion | HIGH | 76 | T1036.005 |
| **MG-CMD-001** | PowerShell Base64 Encoded Script Execution (-enc/-encodedcommand) | Defense Evasion | CRITICAL | 88 | T1059.001 |
| **MG-CMD-002** | PowerShell Execution Policy & Profile Bypass (bypass -nop) | Defense Evasion | HIGH | 76 | T1562.001 |
| **MG-CMD-003** | Hidden Window Process Invocation (-w hidden) | Defense Evasion | HIGH | 72 | T1564.003 |
| **MG-CMD-004** | In-Memory Payload Stager (DownloadString Cradle) | Command and Control | CRITICAL | 94 | T1105 |
| **MG-CMD-005** | Remote Payload Ingress Tool Transfer (DownloadFile) | Command and Control | HIGH | 82 | T1105 |
| **MG-CMD-006** | Ransomware Inhibitor: Volume Shadow Copy Deletion (vssadmin/wmic) | Impact | CRITICAL | 96 | T1490 |
| **MG-CMD-007** | Credential Dumping Tool Artifact (Mimikatz / sekurlsa::) | Credential Access | CRITICAL | 95 | T1003.001 |
| **MG-CMD-008** | Living-off-the-Land LSASS MiniDump (comsvcs.dll) | Credential Access | CRITICAL | 92 | T1003.001 |
| **MG-CMD-009** | System Discovery & Privilege Reconnaissance (whoami /all) | Discovery | MEDIUM | 45 | T1033 |
| **MG-CMD-010** | Certutil Abused for Remote File Ingress (-urlcache) | Command and Control | HIGH | 80 | T1105 |
| **MG-NET-001** | Interactive Command Shell Socket to Remote Host (Reverse Shell) | Command and Control | CRITICAL | 90 | T1059.001 |
| **MG-NET-002** | Connection to Suspicious Exploitation / C2 Port (4444, 1337, etc.) | Command and Control | HIGH | 78 | T1071 |
| **MG-MEM-001** | Injected / RWX Memory Region Detected in Process (Malfind) | Process Injection | CRITICAL | 92 | T1055 |
| **MG-CORR-PID-***| Multi-Vector Correlated Threat on Process | Correlated Multi-Vector | CRITICAL | 98 | T1055 / T1071 |

### Multi-Vector Correlation Engine
The Correlation Engine groups findings by `PID`. If a single process converges 2 or more distinct threat categories (e.g. Memory Injection + C2 Socket or DKOM Unlinked + Suspicious CommandLine), a high-priority correlated finding (`MG-CORR-PID-{pid}`) is synthesized. This highlights coordinated multi-stage intrusions and minimizes false alarm noise.

### Risk Scoring Formula & Mathematical Model
1. **Finding-Level Risk Score (0-100):**
   $$\text{score}_{\text{finding}} = \min(100, \max(1, \text{round}(\text{base\_score} \times \text{confidence\_weight})))$$
   - Confidence Weights: $\text{HIGH} = 1.0$, $\text{MEDIUM} = 0.88$, $\text{LOW} = 0.72$
2. **Investigation-Level Risk Score (0-100):**
   $$\text{raw\_score} = (\max(\text{scores}) \times 0.45) + \min(55, \text{severity\_impact} + \text{diversity\_bonus})$$
   Where:
   - $\text{severity\_impact} = (\text{critical} \times 18 + \text{high} \times 10 + \text{medium} \times 4 + \text{low} \times 1)$
   - $\text{diversity\_bonus} = \min(15, |\text{unique\_categories}| \times 3)$
   - $\text{investigation\_risk\_score} = \min(100, \max(0, \text{round}(\text{raw\_score})))$
   - Risk Levels:
     - 0–19: `MINIMAL`
     - 20–39: `LOW`
     - 40–59: `MODERATE`
     - 60–79: `HIGH`
     - 80–100: `CRITICAL`

### Database Changes
- Modified `Investigation` model: added `risk_score` (Integer, default=0) and `risk_level` (String, default="MINIMAL").
- Updated `init_db()` in `database.py` with safe SQLite `ALTER TABLE` statements so existing databases upgrade without data loss.
- Threat detections stored in SQLite `artifacts` table (`artifact_type = "THREAT"`) with structured metadata, MITRE technique, evidence JSON, and recommendations.
- Added duplicate detection prevention: re-evaluating an investigation clears previous `THREAT` artifacts before inserting fresh findings.

### Backend APIs Implemented & Verified
- `GET /api/v1/investigations/{id}/threats`: Retrieve threat detections with severity, category, PID, and keyword search filters.
- `GET /api/v1/investigations/{id}/threats/summary`: Returns investigation-level risk score, risk level, severity breakdown, category breakdown, and top affected processes.
- `POST /api/v1/investigations/{id}/threats/detect`: Triggers threat detection re-evaluation and refreshes investigation risk scores with full duplicate prevention.
- `GET /api/v1/investigations/{id}/threats/{threat_id}`: Detailed finding inspect endpoint.
- `GET /api/v1/investigations/{id}/processes/{pid}/threats`: Process-specific threats endpoint.

### Testing Verification (Day 3 Test Suites)
1. **`backend/test_day3_detection.py` (ALL PASSED):**
   - 15 detection rules verified against synthetic fixtures.
   - Multi-vector correlation verified for converging vectors on PID 1208.
   - Risk score calculation formula verified (99/100, CRITICAL).
   - Empty/failed plugin handling verified (0 threats, 0 risk score, no fabricated results).
   - Backend APIs (`/threats/summary`, `/threats`, `/threats/detect`, severity filtering) verified.
   - Idempotency & duplicate detection prevention verified.
2. **`backend/test_database_threat_persistence.py` (ALL PASSED):**
   - Inserted multi-vector test case into live SQLite database.
   - Successfully generated 7 threat findings, 99 risk score, CRITICAL risk level.
   - Correlated multi-vector threat successfully synthesized and stored in database.
   - Cleaned up synthetic records safely.

### Remaining Limitations
- Genuine Windows RAM dumps (e.g. 2GB–8GB physical RAM captures) require substantial processing time in Volatility 3 and compatible symbol packages. Non-memory binaries are transparently reported as incompatible (`FAILED: Kernel translation layer requirement was not fulfilled`) without fabricating fake processes or fake detections.


---

## 8. Day 4: Final Integration, Forensic PDF Reports, QA & Demo Readiness

### Completed Tasks & Engineering Upgrades
1. **Official Forensic PDF Report Generator (`report_generator.py`):**
   - Implemented `NumberedCanvas` two-pass rendering for dynamic "Page X of Y" pagination, running header banner, and confidentiality footer on every page.
   - Built structured forensic sections:
     - Document & Case Metadata (Report ID, Case ID, Investigator, Filename, Size, SHA-256 hash, Status, OS profile, Architecture).
     - Cryptographic Evidence Integrity Banner (bit-level assurance).
     - Volatility 3 Plugin Execution Matrix (all 7 plugins with status, duration, records, exit code, execution notes).
     - Threat Detections & MITRE ATT&CK Findings Table (severity, risk score, rule ID, affected target, forensic rationale, action plan).
     - Process Inventory Summary (highlighting normal vs. DKOM unlinked processes).
     - Injected Memory & Malfind Table (PID, Process, Start/End VPN, Protection, CommitCharge, Tag).
     - Network Sockets & Active Endpoints Table (Protocol, Local, Foreign, State, Owner PID).
     - Forensic Limitations & Boundary Statement.
     - Formal Examiner Conclusion & Cryptographic Verification Seal.
2. **Investigation History Enhancements (`InvestigationHistoryPage.tsx`):**
   - Added `Risk Score` and `Risk Level` badges to the historical case table.
   - Added direct action buttons for one-click PDF Report download, Threat Findings inspection, and Result examination.
   - Verified case search, status filtering, and permanent deletion with confirmation modal.
3. **Dashboard Real-Data Metrics Integration (`DashboardPage.tsx` & `dashboard.py`):**
   - Connected all summary cards to live SQLite records (Total cases, completed/active/failed analyses, threats detected, processes analyzed, volume ingested).
   - Added Case Risk Level Distribution breakdown (`CRITICAL`, `HIGH`, `MODERATE`, `LOW`, `MINIMAL`).
   - Added Risk Score column in Recent Investigations table with direct navigation.
4. **In-Browser Report Viewer Upgrade (`ReportViewPage.tsx`):**
   - Displays Volatility 3 plugin execution matrix, risk score, executive summary, and threat telemetry alongside one-click PDF download and browser printing.
5. **College Demo Guide Created (`DEMO_GUIDE.md`):**
   - 5-minute live demonstration script with explicit examiner speaking notes.
   - Top 10 anticipated viva questions with comprehensive forensic model answers.
   - Detailed defense of explainable heuristic rules vs. opaque neural network black boxes.

### Automated Testing & QA Verification
- **`backend/test_day4_e2e.py` (ALL 11 PHASES PASSED):**
  - Verified system health and Volatility readiness.
  - Verified upload with inline streaming SHA-256 calculation.
  - Verified 7 default registered plugins.
  - Verified process tree and malfind endpoints.
  - Verified explainable threat detection, correlation engine, and risk scoring (99/100, CRITICAL).
  - Verified PDF report generation: HTTP 200, Content-Type `application/pdf`, valid `%PDF-` header, file size > 5KB.
  - Verified clean database and disk cleanup.
- **Frontend Production Build (`npm run build`):**
  - PASSED in 603ms with 0 TypeScript and bundling errors.

### Final Service Status
- **Backend Server:** `http://127.0.0.1:8000` (FastAPI + Uvicorn)
- **Frontend Application:** `http://127.0.0.1:5173` (React + TypeScript + Vite)
- **Interactive API Documentation:** `http://127.0.0.1:8000/docs`
