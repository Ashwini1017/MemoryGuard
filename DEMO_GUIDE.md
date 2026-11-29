# MemoryGuard — College Project Demonstration & Viva Guide
**B.Tech Computer Science & Engineering (Final Year Major Project)**  
**System:** MemoryGuard — AI-Assisted Memory Forensics & Threat Detection System  

---

## 1. Project Introduction & Overview
**MemoryGuard** is an automated, web-based digital memory forensics and explainable threat detection platform. It allows incident response teams and digital forensic examiners to upload volatile physical memory dump images (`.raw`, `.dmp`, `.vmem`), extract core kernel forensic artifacts using **Volatility 3**, detect stealthy adversarial activity through an **explainable heuristic detection engine**, perform **multi-vector threat correlation**, calculate an objective **forensic risk score (0–100)**, and export a court-admissible, tamper-evident **forensic PDF report** with full cryptographic chain-of-custody verification.

---

## 2. Problem Statement
1. **Volatile Memory Complexity:** Modern advanced persistent threats (APTs), rootkits, fileless malware, and memory-injected payloads execute entirely in RAM, leaving zero traces on traditional disk filesystems.
2. **Manual & Unfriendly CLI Tools:** Existing memory forensic tools like Volatility 3 are command-line intensive, requiring deep knowledge of kernel symbol tables, manual plugin sequencing, and complex parameter tuning.
3. **The "Black Box" Problem in AI:** Many proposed AI/ML forensic systems use opaque neural networks that fail in legal environments because they cannot explain *why* an alert was generated or cite verifiable memory offsets.
4. **Lack of Correlation & Chain of Custody:** Disconnected plugin outputs make it difficult for investigators to connect an injected memory section with a reverse shell socket and a parent-child execution anomaly on the same process.

---

## 3. Project Objectives
- **Automate Volatility 3:** Provide an asynchronous background execution pipeline running 7 core Windows memory analysis plugins (`windows.info`, `windows.pslist`, `windows.pstree`, `windows.psscan`, `windows.cmdline`, `windows.netscan`, `windows.malware.malfind`).
- **Cryptographic Chain of Custody:** Compute and verify bit-level streaming SHA-256 hashes during file ingestion to ensure evidence integrity under NIST SP 800-86 and ISO/IEC 27037 standards.
- **Explainable Threat Detection:** Formulate 18 transparent heuristic detection rules mapped to the **MITRE ATT&CK** matrix, providing exact memory evidence offsets, rationale, and remediation steps.
- **Multi-Vector Correlation:** Automatically correlate disparate indicators (e.g., Code Injection + Reverse Shell + Suspicious CommandLine) occurring on the same Process ID (PID).
- **Mathematical Risk Scoring:** Implement a bounded, weighted 0–100 risk scoring algorithm that accounts for severity impact, category diversity, and rule confidence.
- **Official PDF Reporting:** Generate a comprehensive, professional forensic report with execution matrices, process inventories, MITRE mappings, and digital examiner sign-offs.

---

## 4. System Architecture & Technologies Used

```
+-------------------------------------------------------------------------+
|                       FRONTEND: React 19 + TypeScript + Vite            |
|  - Forensic Dashboard (Recharts Metrics & Severity Distribution)        |
|  - Drag & Drop Upload Zone with Instant SHA-256 Feedback                |
|  - Multi-View Process Inspector (PsList, PsScan, Recursive PsTree)      |
|  - Network Sockets Explorer & Injected Memory (Malfind) Telemetry       |
|  - Explainable Threat Findings & Correlated Intrusion Center            |
|  - Official Forensic Certification & In-Browser PDF Report Viewer      |
+------------------------------------+------------------------------------+
                                     | REST APIs (HTTP / JSON / MultiPart)
+------------------------------------+------------------------------------+
|                       BACKEND: FastAPI + Python 3.14                   |
|  - Secure Upload Storage Service (Chunked Streaming I/O)                |
|  - Cryptographic Engine (Streaming SHA-256 Hasher)                      |
|  - Subprocess Volatility 3 Runner (-q --quiet, JSON TreeGrid Parser)    |
|  - Asynchronous Background Task Orchestrator                            |
|  - Explainable Forensic Detection Rules Engine (MITRE ATT&CK Mapped)    |
|  - Multi-Vector Correlation Engine (PID Grouping & Convergence)         |
|  - Weighted Risk Scoring Model (0-100 Bounded Mathematical Formula)     |
|  - ReportLab PDF Generation Service (Two-Pass Dynamic NumberedCanvas)   |
+------------------------------------+------------------------------------+
                                     | SQLAlchemy ORM
+------------------------------------+------------------------------------+
|                       DATABASE & STORAGE LAYER                          |
|  - SQLite Relational Store: Investigations, Jobs, Artifacts             |
|  - Physical Evidence Vault: /backend/storage/uploads                    |
|  - Forensic Artifacts Repository: /backend/storage/outputs              |
|  - Official Signed PDF Archive: /backend/storage/reports                |
+-------------------------------------------------------------------------+
```

### Technology Breakdown
- **Frontend:** React 19, TypeScript, Vite, Tailwind CSS, Lucide Icons, Recharts, Axios.
- **Backend:** Python 3.14, FastAPI, Uvicorn, SQLAlchemy ORM, Pydantic v2.
- **Database:** SQLite (WAL mode, non-destructive migration).
- **Forensic Engine:** Volatility 3 v2.28.2 (`vol.exe`).
- **PDF Generation:** ReportLab 5.1.0 (`Platypus`, `NumberedCanvas`, `TableStyle`).

---

## 5. System Workflow
1. **Acquisition & Ingestion:** The investigator selects or drags a memory dump file (`.raw`, `.dmp`, `.vmem`, `.bin`, `.img`, `.mem`, `.dd`) into the interface.
2. **Streaming Cryptographic Hashing:** While streaming to disk, the backend computes the SHA-256 hash in 64 KB memory chunks. The hash is saved to SQLite as the immutable evidence benchmark.
3. **Volatility 3 Execution:** Analysis jobs are initialized for 7 plugins. Volatility 3 runs asynchronously with quiet formatting (`-q`) and JSON output.
4. **TreeGrid Parsing & Storage:** Raw plugin output is parsed into structured artifacts (`PROCESS`, `NETWORK`, `MALFIND`, `CMDLINE`). DKOM unlinked processes are identified by cross-referencing `psscan` against `pslist`.
5. **Explainable Detection & Correlation:** The rules engine evaluates forensic patterns against the extracted artifacts, assigns risk scores, and synthesizes correlated multi-vector threats for converging indicators.
6. **Report Generation:** A certified forensic PDF report is generated containing the complete evidentiary chain, plugin execution matrix, process table, threat findings, and examiner sign-off.

---

## 6. How to Start the Project

### Terminal 1: Backend Server (FastAPI on Port 8000)
```powershell
cd C:\Users\DELL\Desktop\MemoryGuard\backend
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```
*API Documentation will be live at `http://127.0.0.1:8000/docs`.*

### Terminal 2: Frontend Server (Vite on Port 5173)
```powershell
cd C:\Users\DELL\Desktop\MemoryGuard\frontend
npm run dev -- --host 127.0.0.1 --port 5173
```
*Web dashboard will be live at `http://127.0.0.1:5173/`.*

### Automated Test Suite Execution
```powershell
# Run Day 2 Pipeline Audit:
python backend/test_day2_integration.py

# Run Day 3 Threat Detection & Correlation Tests:
python backend/test_day3_detection.py

# Run Day 4 Complete End-to-End QA Suite:
python backend/test_day4_e2e.py
```

---

## 7. Deep-Dive Explanations of Core Modules

### A. SHA-256 Evidence Integrity Verification
- **Principle:** Digital forensics requires proof that evidence has not been modified between acquisition and analysis.
- **Implementation:** MemoryGuard uses Python's `hashlib.sha256()` with streaming 64 KB chunk reads (`hasher.py`). The resulting 64-character hexadecimal digest is stored in the database and stamped onto the PDF report. If a single byte of the dump changes, the hash changes completely (avalanche effect).

### B. Volatility 3 Integration & Translation Layers
- **Principle:** Windows memory dumps consist of raw physical pages. Volatility translates physical memory addresses into virtual kernel objects (`EPROCESS`, `_ETHREAD`, `_VAD`) by reading kernel symbol tables (PDBs).
- **Implementation:** MemoryGuard executes `vol.exe` with `-q` (suppressing terminal cache progress spam) and `-r json`. Non-memory binary files fail Volatility's kernel translation layer check. The system transparently flags them as `FAILED: Kernel translation layer requirement was not fulfilled` rather than fabricating fake processes.

### C. Process Analysis & DKOM Detection
- **`windows.pslist`:** Traverses the active doubly linked list (`ActiveProcessLinks`) of `EPROCESS` structures in the kernel.
- **`windows.psscan`:** Scans physical memory pools for `_POOL_HEADER` tags matching process signatures (`Proc`), carving terminated or intentionally hidden processes.
- **Direct Kernel Object Manipulation (DKOM):** Rootkits alter the pointers in `ActiveProcessLinks` to unlink malware from Task Manager while keeping the process executing. MemoryGuard compares `psscan` against `pslist` and marks unlinked processes with a red `DKOM UNLINKED` badge (Rule `MG-PROC-003`, MITRE T1014).

### D. Malfind & Code Injection
- **`windows.malware.malfind`:** Scans Virtual Address Descriptors (`VAD`) for memory regions allocated with `PAGE_EXECUTE_READWRITE` (RWX) protection that are not backed by an executable image file on disk.
- **Why Suspicious:** Legitimate Windows applications map executable code from signed DLLs or EXEs. Unbacked RWX memory is a primary signature of reflective DLL injection, shellcode delivery, or Cobalt Strike beacons (Rule `MG-MEM-001`, MITRE T1055).

### E. Explainable Threat Detection vs. Black-Box AI
- **Explainable Heuristics:** Every detection rule provides:
  1. Exact anomalous evidence (PID, command-line arguments, IP/Port, memory protection).
  2. Concrete forensic rationale explaining why the behavior violates Windows operational baselines.
  3. Actionable investigator remediation steps.
- **No False Claims:** We clearly state that this is an evidence-based expert rules engine rather than an unexplainable neural network.

### F. Multi-Vector Threat Correlation
- When an attacker compromises a host, multiple indicators occur in sequence: a document spawns a shell, the shell executes an encoded stager, code is injected into memory, and a reverse shell connects to a remote C2.
- The Correlation Engine groups findings by `PID`. When two or more distinct categories coincide on the same PID, it synthesizes a consolidated high-severity alert (`MG-CORR-PID-{pid}` with a risk score of 98), reducing alert fatigue.

### G. Mathematical Risk Scoring Formula
$$\text{Investigation Risk Score} = \min(100, \max(0, \text{round}((\max(\text{scores}) \times 0.45) + \min(55, \text{SeverityImpact} + \text{DiversityBonus}))))$$
- $\text{SeverityImpact} = (\text{critical} \times 18 + \text{high} \times 10 + \text{medium} \times 4 + \text{low} \times 1)$
- $\text{DiversityBonus} = \min(15, |\text{unique\_categories}| \times 3)$
- Bounded between 0 and 100 with five calibrated operational tiers: `MINIMAL` (0–19), `LOW` (20–39), `MODERATE` (40–59), `HIGH` (60–79), and `CRITICAL` (80–100).

---

## 8. Five-Minute Live Demonstration Script

### Minute 1: Introduction & Dashboard Overview (Home Page)
- **Action:** Open `http://127.0.0.1:5173/` in the browser.
- **Talking Points:**
  - *"Good morning, respected examiners. Today I present MemoryGuard, an automated digital memory forensics and threat detection system."*
  - Point to the **Dashboard**: *"Here on the dashboard, we see real-time statistics aggregated from our SQLite database: total ingested cases, active vs. completed investigations, threat severity distribution, and recent memory cases."*
  - *"The interface uses a professional, dark cybersecurity operations center aesthetic with subtle cyan indicators."*

### Minute 2: Ingesting a Memory Dump & Cryptographic Verification
- **Action:** Click on **`+ New Investigation`** in the navigation bar.
- **Talking Points:**
  - *"In digital forensics, establishing evidence integrity is paramount under ISO/IEC 27037 standards."*
  - Select or drag a memory image (e.g. `.raw`, `.dmp`). Fill in Case Name: `Campus Host Intrusion`, Investigator: `Examiner Demo`.
  - Click **Ingest & Verify Memory Dump**.
  - *"Notice the upload progress bar and immediate calculation of the SHA-256 hash. The backend calculates this hash inline using streaming I/O in 64 KB chunks so that large gigabyte-scale RAM images do not exhaust system memory."*

### Minute 3: Memory Analysis & Volatility 3 Execution
- **Action:** Navigate to **`Memory Analysis Results`**.
- **Talking Points:**
  - *"Once ingested, the target image is passed to our Volatility 3 execution pipeline."*
  - Point to the **Volatility 3 Plugin Execution Matrix**:
    - *"Here we have 7 core plugins: windows.info, pslist, pstree, psscan, cmdline, netscan, and malfind."*
    - Explain transparency: *"When a non-memory binary is tested, our engine does not fabricate false results. It transparently reports translation layer requirement failures. When a valid memory dump is processed, each plugin executes asynchronously in the background, updating execution times and artifact counters in real time."*

### Minute 4: Process Analysis, Tree Hierarchy & Malfind
- **Action:** Navigate to **`Process Analysis`**.
- **Talking Points:**
  - *"In the Process Analysis module, we offer three synchronized analytical views:"*
  - **PsList & Scan Tab:** Point to the process table with `PID`, `PPID`, and `Source Plugin`. Point out the `DKOM UNLINKED` red badge: *"Our system detects rootkits that unlink malware from the active process list by comparing pool tag carves (psscan) against the linked list (pslist)."*
  - **PsTree Hierarchy Tab:** Click the **PsTree Hierarchy** view. *"This renders the parent-child execution tree, enabling examiners to spot abnormal relationships, such as Word spawning PowerShell."*
  - **Malfind Tab:** Switch to the **Malfind** tab. *"Here, the system displays injected memory regions with PAGE_EXECUTE_READWRITE permissions, along with interactive assembly disassembly and raw hexdump inspection."*

### Minute 5: Explainable Threat Detection & Official PDF Report
- **Action:** Navigate to **`Threat Findings`**, then click **`Report View`**.
- **Talking Points:**
  - In **Threat Findings**: *"Instead of a black-box AI model, MemoryGuard utilizes an explainable rules engine grounded in MITRE ATT&CK. Every finding displays the exact evidence, rationale, and remediation steps."*
  - Show the **Multi-Vector Correlated Finding**: *"Notice this correlated alert for PowerShell (PID 1024): the correlation engine converged code injection, a reverse shell socket, and an encoded command into a unified high-priority incident with a 99/100 Critical Risk Score."*
  - In **Report View**: *"Finally, examiners can view the certified forensic certificate and click 'Download Official PDF Report'."*
  - Click **Download Official PDF Report** to show the generated PDF. Show the title, SHA-256 cryptographic banner, plugin execution matrix, threat findings, and digital sign-off.
  - *"Thank you. I am now open to your questions."*

---

## 9. Top 10 Anticipated Viva Questions & Model Answers

### Q1: Why did you choose Volatility 3 instead of Volatility 2?
> **Answer:** Volatility 3 is the modern, complete Python 3 rewrite of the Volatility framework. It eliminates the legacy Volatility 2 requirement of manually guessing OS profiles (like `Win7SP1x64`). Instead, Volatility 3 dynamically identifies the kernel build and automatically fetches matching Intermediate Symbol Format (ISF) tables, making it significantly more reliable across modern Windows 10 and 11 builds.

### Q2: What is Direct Kernel Object Manipulation (DKOM) and how does MemoryGuard detect it?
> **Answer:** DKOM is an advanced rootkit technique where malware directly alters operating system kernel structures in memory. Specifically, it modifies the `FLINK` and `BLINK` pointers in the `ActiveProcessLinks` doubly linked list of the target `EPROCESS` structure, unlinking the process so standard tools like Task Manager or `windows.pslist` cannot see it. MemoryGuard detects this by running `windows.psscan`, which carves physical memory looking for `_POOL_HEADER` structures matching process tags. Any process found in `psscan` but absent from `pslist` is flagged with Rule `MG-PROC-003` as a DKOM unlinked rootkit.

### Q3: Why did you use an explainable heuristic rules engine instead of Deep Learning?
> **Answer:** In digital forensics and court proceedings, evidence must satisfy the Daubert standard: scientific validity, repeatability, and explainability. A deep neural network acts as a black box: it may classify a memory dump as malicious with 95% confidence, but it cannot cite the exact memory address, the specific API calls, or explain *why* to a judge or jury. MemoryGuard's heuristic rules map directly to verifiable MITRE ATT&CK tactics, cite bit-level evidence artifacts, and provide concrete remediation steps.

### Q4: How do you prevent evidence contamination during file upload?
> **Answer:** We adhere to NIST SP 800-86 guidelines. Uploaded dumps are treated as read-only physical evidence. The backend reads the upload stream in 64 KB chunks and simultaneously writes to a secure evidence vault while calculating the SHA-256 hash inline in a single I/O pass. The physical dump is never modified by any analysis plugin; Volatility 3 accesses the image in read-only binary mode.

### Q5: How does your risk scoring formula work?
> **Answer:** The formula calculates a bounded 0–100 score:
> $$\text{Score} = (\max(\text{finding\_scores}) \times 0.45) + \min(55, \text{SeverityImpact} + \text{DiversityBonus})$$
> It anchors 45% of the score to the single most severe detection, while the remaining 55% evaluates the aggregate severity impact and category diversity. This prevents a host with 50 trivial low-severity flags from scoring higher than a host with a single verified ransomware or credential dumping artifact.

### Q6: What does Malfind look for and why is PAGE_EXECUTE_READWRITE suspicious?
> **Answer:** `windows.malware.malfind` inspects Virtual Address Descriptors (VAD) for private, unbacked allocations that have both Write and Execute permissions. Under the Data Execution Prevention (DEP / W^X) security model, memory should either be writeable or executable, but rarely both. Legitimate software compiles code into executable pages backed by disk binaries. Allocating private RWX memory in an existing process is the standard mechanism for shellcode injection, process hollowing, and reflective DLL loading.

### Q7: What happens when an invalid or corrupted file is uploaded?
> **Answer:** MemoryGuard enforces strict validation. At the HTTP layer, file extensions are checked against an allowed forensic whitelist (`.raw`, `.dmp`, `.vmem`, `.bin`, `.img`, `.mem`, `.dd`). During analysis, Volatility checks the memory layout for Windows kernel translation layers. If a random binary or corrupt file is submitted, Volatility returns an unsatisfied layer requirement error. MemoryGuard catches this and accurately reports `FAILED: Kernel translation layer requirement was not fulfilled` rather than fabricating fake analysis results.

### Q8: How does the Correlation Engine minimize alert fatigue?
> **Answer:** In a real attack, multiple alerts trigger on the same compromised process (e.g., encoded command line, RWX injection, C2 socket). If reported separately, the analyst receives fragmented alerts. MemoryGuard groups detections by `PID`. When two or more distinct attack categories converge on the same process, the Correlation Engine synthesizes a single composite alert (`MG-CORR-PID-{pid}`) with a risk score of 98, highlighting the multi-stage attack and suppressing duplicate notifications.

### Q9: How does the PDF report guarantee evidence authenticity?
> **Answer:** The PDF report is generated using ReportLab with a two-pass `NumberedCanvas`. It documents the complete chain of custody: Lead Investigator, acquisition timestamp, evidence size, and the full 64-character SHA-256 cryptographic hash. It also embeds the Volatility plugin matrix with exact exit codes and execution durations, an inventory of recovered processes, MITRE ATT&CK threat mappings, forensic limitations, and an official examiner sign-off block.

### Q10: What are the current limitations of the system?
> **Answer:** 
> 1. **Analysis Duration:** Full physical RAM captures (8 GB–16 GB) require significant disk I/O and processing time (several minutes in Volatility 3).
> 2. **Symbol Dependencies:** Offline analysis requires matching ISF symbol tables for specific Windows builds.
> 3. **Encrypted C2:** While the system detects outbound sockets to known C2 ports or reverse shells, decrypting TLS-encrypted payload content requires secondary live memory key extraction.
