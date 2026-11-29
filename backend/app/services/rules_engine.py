import base64
import re
from typing import List, Dict, Any, Optional, Tuple

class RulesEngine:
    """
    Explainable Forensic Threat Detection & Correlation Engine.
    Analyzes actual extracted Windows memory forensic artifacts:
    - Process structures (PsList, PsScan, PsTree)
    - Command-line invocations (CmdLine)
    - Active & historical network sockets (NetScan)
    - Memory pool injections & RWX allocations (Malfind)

    Grounds all detections in MITRE ATT&CK tactics with explicit,
    transparent forensic evidence and actionable investigator remediation.
    """

    KNOWN_SYSTEM_PROCESSES = {
        "smss.exe": {
            "expected_parents": ["system", "smss.exe"],
            "expected_paths": [r"c:\windows\system32\smss.exe", r"system32\smss.exe"],
        },
        "csrss.exe": {
            "expected_parents": ["smss.exe"],
            "expected_paths": [r"c:\windows\system32\csrss.exe", r"system32\csrss.exe"],
        },
        "wininit.exe": {
            "expected_parents": ["smss.exe"],
            "expected_paths": [r"c:\windows\system32\wininit.exe", r"system32\wininit.exe"],
        },
        "services.exe": {
            "expected_parents": ["wininit.exe"],
            "expected_paths": [r"c:\windows\system32\services.exe", r"system32\services.exe"],
        },
        "lsass.exe": {
            "expected_parents": ["wininit.exe"],
            "expected_paths": [r"c:\windows\system32\lsass.exe", r"system32\lsass.exe"],
        },
        "svchost.exe": {
            "expected_parents": ["services.exe"],
            "expected_paths": [r"c:\windows\system32\svchost.exe", r"system32\svchost.exe"],
        },
        "explorer.exe": {
            "expected_parents": ["userinit.exe", "winlogon.exe"],
            "expected_paths": [r"c:\windows\explorer.exe", r"windows\explorer.exe"],
        },
    }

    TYPOSQUAT_PATTERNS = [
        (r"^svch0st\.exe$", "svchost.exe"),
        (r"^scvhost\.exe$", "svchost.exe"),
        (r"^svchostt\.exe$", "svchost.exe"),
        (r"^lsas\.exe$", "lsass.exe"),
        (r"^lssas\.exe$", "lsass.exe"),
        (r"^csrs\.exe$", "csrss.exe"),
        (r"^smsss\.exe$", "smss.exe"),
        (r"^taskmrg\.exe$", "taskmgr.exe"),
        (r"^explorerr\.exe$", "explorer.exe"),
    ]

    SUSPICIOUS_PATHS = [
        (r"\\appdata\\", "User AppData Directory (common malware staging point)"),
        (r"\\temp\\", "System/User Temp Directory (standard dropper drop location)"),
        (r"\\downloads\\", "User Downloads Directory (unvetted downloaded binary execution)"),
        (r"\\perflogs\\", "PerfLogs Directory (stealth evasion path)"),
        (r"\\users\\public\\", "Public User Directory (unrestricted write location)"),
    ]

    SUSPICIOUS_CMD_RULES = [
        {
            "keyword": "-enc",
            "rule_id": "MG-CMD-001",
            "title": "PowerShell Base64 Encoded Script Execution",
            "category": "Defense Evasion",
            "severity": "CRITICAL",
            "base_score": 88,
            "confidence": "HIGH",
            "mitre": "T1059.001 - PowerShell: Encoded Command",
            "desc": "Process executed with Base64 encoding (-enc/-encodedcommand) commonly utilized to obscure malicious payloads and evade endpoint inspection.",
            "recommendation": "Decode and analyze the embedded Base64 payload; inspect child processes and outbound network connections.",
        },
        {
            "keyword": "-encodedcommand",
            "rule_id": "MG-CMD-001",
            "title": "PowerShell Base64 Encoded Script Execution",
            "category": "Defense Evasion",
            "severity": "CRITICAL",
            "base_score": 88,
            "confidence": "HIGH",
            "mitre": "T1059.001 - PowerShell: Encoded Command",
            "desc": "Process executed with Base64 encoding (-encodedcommand) commonly utilized to obscure malicious payloads and evade endpoint inspection.",
            "recommendation": "Decode and analyze the embedded Base64 payload; inspect child processes and outbound network connections.",
        },
        {
            "keyword": "bypass -nop",
            "rule_id": "MG-CMD-002",
            "title": "PowerShell Execution Policy & Profile Bypass",
            "category": "Defense Evasion",
            "severity": "HIGH",
            "base_score": 76,
            "confidence": "HIGH",
            "mitre": "T1562.001 - Impair Defenses: Disable or Modify Tools",
            "desc": "PowerShell invoked with policy bypass flags (-ExecutionPolicy Bypass -NoProfile) designed to override administrative restrictions.",
            "recommendation": "Determine originating parent script and assess script block logging telemetry if available.",
        },
        {
            "keyword": "-w hidden",
            "rule_id": "MG-CMD-003",
            "title": "Hidden Window Process Invocation",
            "category": "Defense Evasion",
            "severity": "HIGH",
            "base_score": 72,
            "confidence": "HIGH",
            "mitre": "T1564.003 - Hide Artifacts: Hidden Window",
            "desc": "Process launched with hidden window styling (-WindowStyle Hidden) to conceal console activity from interactive desktop users.",
            "recommendation": "Inspect command arguments, parent process, and associated network sockets.",
        },
        {
            "keyword": "downloadstring",
            "rule_id": "MG-CMD-004",
            "title": "In-Memory Payload Stager (DownloadString Cradle)",
            "category": "Command and Control",
            "severity": "CRITICAL",
            "base_score": 94,
            "confidence": "HIGH",
            "mitre": "T1105 - Ingress Tool Transfer",
            "desc": "PowerShell WebClient.DownloadString in-memory download cradle detected. Directly stages and executes remote code without disk artifact creation.",
            "recommendation": "Identify remote URL, capture extracted network telemetry, and isolate endpoint.",
        },
        {
            "keyword": "downloadfile",
            "rule_id": "MG-CMD-005",
            "title": "Remote Payload Ingress Tool Transfer (DownloadFile)",
            "category": "Command and Control",
            "severity": "HIGH",
            "base_score": 82,
            "confidence": "HIGH",
            "mitre": "T1105 - Ingress Tool Transfer",
            "desc": "Process initiated automated file download via WebClient.DownloadFile to fetch second-stage payloads.",
            "recommendation": "Extract downloaded destination path from arguments and submit hash to threat feeds.",
        },
        {
            "keyword": "vssadmin delete shadows",
            "rule_id": "MG-CMD-006",
            "title": "Ransomware Inhibitor: Volume Shadow Copy Deletion",
            "category": "Impact",
            "severity": "CRITICAL",
            "base_score": 96,
            "confidence": "HIGH",
            "mitre": "T1490 - Inhibit System Recovery",
            "desc": "Command attempted deletion of Volume Shadow Copies (vssadmin delete shadows /all /quiet), a hallmark indicator of active ransomware pre-encryption.",
            "recommendation": "Immediately isolate host to prevent network encryption spread. Review event logs for preceding lateral movement.",
        },
        {
            "keyword": "wmic shadowcopy delete",
            "rule_id": "MG-CMD-006",
            "title": "Ransomware Inhibitor: WMI Shadow Copy Deletion",
            "category": "Impact",
            "severity": "CRITICAL",
            "base_score": 96,
            "confidence": "HIGH",
            "mitre": "T1490 - Inhibit System Recovery",
            "desc": "WMI invoked to destroy Windows Volume Shadow Copies. High probability ransomware operational step.",
            "recommendation": "Isolate system and inspect filesystem for active mass-encryption processes.",
        },
        {
            "keyword": "mimikatz",
            "rule_id": "MG-CMD-007",
            "title": "Credential Dumping Tool Artifact (Mimikatz)",
            "category": "Credential Access",
            "severity": "CRITICAL",
            "base_score": 95,
            "confidence": "HIGH",
            "mitre": "T1003.001 - OS Credential Dumping: LSASS Memory",
            "desc": "Invocation or in-memory artifact containing known Mimikatz credential theft framework syntax.",
            "recommendation": "Assume domain credentials accessed from this host are compromised. Initiate enterprise credential rotations immediately.",
        },
        {
            "keyword": "sekurlsa::",
            "rule_id": "MG-CMD-007",
            "title": "LSASS Credential Extraction Module (Sekurlsa)",
            "category": "Credential Access",
            "severity": "CRITICAL",
            "base_score": 96,
            "confidence": "HIGH",
            "mitre": "T1003.001 - OS Credential Dumping: LSASS Memory",
            "desc": "Direct invocation of Mimikatz sekurlsa module targeting plaintext and NTLM passwords stored in LSASS memory.",
            "recommendation": "Isolate host, revoke active Kerberos TGTs, and inspect domain controller authentication logs.",
        },
        {
            "keyword": "comsvcs.dll, minidump",
            "rule_id": "MG-CMD-008",
            "title": "Native Living-off-the-Land LSASS Memory Dump",
            "category": "Credential Access",
            "severity": "CRITICAL",
            "base_score": 92,
            "confidence": "HIGH",
            "mitre": "T1003.001 - OS Credential Dumping: LSASS Memory",
            "desc": "Rundll32 abusing comsvcs.dll MiniDump export to dump LSASS process memory without third-party tooling.",
            "recommendation": "Identify destination dump path, check for exfiltration sockets, and rotate host credentials.",
        },
        {
            "keyword": "whoami /all",
            "rule_id": "MG-CMD-009",
            "title": "System Discovery & Privilege Reconnaissance",
            "category": "Discovery",
            "severity": "MEDIUM",
            "base_score": 45,
            "confidence": "MEDIUM",
            "mitre": "T1033 - System Owner/User Discovery",
            "desc": "User reconnaissance command executed to enumerate tokens, group memberships, and assigned system privileges.",
            "recommendation": "Correlate with parent process to establish whether invocation is legitimate administrative triage or post-exploitation surveying.",
        },
        {
            "keyword": "certutil -urlcache",
            "rule_id": "MG-CMD-010",
            "title": "Certutil Abused for Remote File Ingress",
            "category": "Command and Control",
            "severity": "HIGH",
            "base_score": 80,
            "confidence": "HIGH",
            "mitre": "T1105 - Ingress Tool Transfer",
            "desc": "Windows Certificate Utility certutil.exe abused with -urlcache flag to download remote binaries, bypassing standard web proxy controls.",
            "recommendation": "Analyze URL passed to certutil and inspect downloaded certificate cache files.",
        },
    ]

    SUSPICIOUS_C2_PORTS = {
        4444: "Metasploit default multi/handler C2 port",
        1337: "Common hacker / CTF reverse shell listener",
        5555: "Custom C2 / Android ADB exploit port",
        6666: "IRC botnet / custom reverse shell port",
        8888: "Alternative HTTP proxy / C2 channel",
        9999: "Urgent/C2 reverse shell listener",
        31337: "Classic Back Orifice Trojan default port",
        7070: "AnyDesk / Cobalt Strike custom listener port",
    }

    CONFIDENCE_WEIGHTS = {
        "HIGH": 1.0,
        "MEDIUM": 0.88,
        "LOW": 0.72,
    }

    @classmethod
    def calculate_finding_risk_score(cls, base_score: int, confidence: str) -> int:
        """Calculate finding-level risk score (0-100) based on base severity and rule confidence."""
        weight = cls.CONFIDENCE_WEIGHTS.get(confidence.upper(), 0.85)
        score = int(round(base_score * weight))
        return max(1, min(100, score))

    @classmethod
    def calculate_investigation_risk_score(cls, findings: List[Dict[str, Any]]) -> Tuple[int, str]:
        """
        Principled Investigation Risk Scoring Formula (0-100):
        If zero findings: Score = 0 (MINIMAL)

        Formula:
          max_finding_score = max(finding.risk_score)
          severity_impact = (critical * 18 + high * 10 + medium * 4 + low * 1)
          diversity_bonus = min(15, count(distinct threat categories) * 3)
          composite = (max_finding_score * 0.45) + min(55, severity_impact + diversity_bonus)
          investigation_score = clamp(round(composite), 0, 100)

        Categories:
          0-19:   MINIMAL
          20-39:  LOW
          40-59:  MODERATE
          60-79:  HIGH
          80-100: CRITICAL
        """
        if not findings:
            return 0, "MINIMAL"

        max_finding_score = max(f.get("risk_score", 10) for f in findings)
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFORMATIONAL": 0}
        categories = set()

        for f in findings:
            sev = f.get("severity", "MEDIUM").upper()
            counts[sev] = counts.get(sev, 0) + 1
            if f.get("category"):
                categories.add(f["category"])

        severity_impact = (
            counts["CRITICAL"] * 18
            + counts["HIGH"] * 10
            + counts["MEDIUM"] * 4
            + counts["LOW"] * 1
        )
        diversity_bonus = min(15, len(categories) * 3)
        composite = (max_finding_score * 0.45) + min(55, severity_impact + diversity_bonus)
        final_score = int(max(0, min(100, round(composite))))

        if final_score >= 80:
            level = "CRITICAL"
        elif final_score >= 60:
            level = "HIGH"
        elif final_score >= 40:
            level = "MODERATE"
        elif final_score >= 20:
            level = "LOW"
        else:
            level = "MINIMAL"

        return final_score, level

    @classmethod
    def evaluate_all(
        cls,
        processes: List[Dict[str, Any]],
        connections: List[Dict[str, Any]],
        malfind_hits: List[Dict[str, Any]] = None,
    ) -> List[Dict[str, Any]]:
        """
        Full forensic evaluation pipeline:
        1. Evaluate individual process, commandline, network, and malfind artifacts.
        2. Correlate artifacts sharing the same PID across multiple detection vectors.
        3. Deduplicate overlapping indicators and return explainable findings.
        """
        findings: List[Dict[str, Any]] = []

        # 1. Process & Command Line Detections
        findings.extend(cls.evaluate_processes(processes))

        # 2. Network Sockets & C2 Detections
        findings.extend(cls.evaluate_network(connections, processes))

        # 3. Memory Injections & RWX Sections (Malfind)
        if malfind_hits:
            findings.extend(cls.evaluate_malfind(malfind_hits, processes))

        # 4. Multi-Vector Correlation Engine
        correlated_findings = cls.correlate_threats(findings, processes, connections, malfind_hits)

        return correlated_findings

    @classmethod
    def evaluate_processes(cls, processes: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        findings = []
        proc_by_pid = {p.get("PID"): p for p in processes if p.get("PID") is not None}

        for p in processes:
            name = (p.get("ImageFileName") or p.get("Name") or "").lower()
            pid = p.get("PID")
            ppid = p.get("PPID")
            parent = proc_by_pid.get(ppid)
            parent_name = (parent.get("ImageFileName") or parent.get("Name") or "").lower() if parent else "Unknown"
            cmdline = (p.get("CommandLine") or p.get("Args") or "")
            cmdline_lower = cmdline.lower()

            # --- Rule 1: Office/Productivity Application Spawning Command Shell ---
            shell_processes = ["cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe"]
            office_parents = ["winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "acrord32.exe"]
            if name in shell_processes and parent_name in office_parents:
                findings.append({
                    "rule_id": "MG-PROC-001",
                    "title": f"Productivity Application Spawning Command Interpreter ({name})",
                    "category": "Process Execution",
                    "severity": "CRITICAL",
                    "base_score": 92,
                    "confidence": "HIGH",
                    "risk_score": cls.calculate_finding_risk_score(92, "HIGH"),
                    "process_name": name,
                    "pid": pid,
                    "related_network": None,
                    "mitre_technique": "T1204.002 - Malicious File Execution",
                    "explanation": f"Process '{name}' (PID: {pid}) was spawned by productivity application '{parent_name}' (PPID: {ppid}). Standard documents do not legitimately require command interpreters; this is a signature indicator of weaponized document macros, CVE exploitation, or spearphishing attachment execution.",
                    "evidence": {
                        "child_process": name,
                        "child_pid": pid,
                        "parent_process": parent_name,
                        "parent_ppid": ppid,
                        "command_line": cmdline,
                    },
                    "recommendation": "Inspect parent document file on disk, examine dumped strings in child process memory, and identify any subsequent spawned processes or child network sockets.",
                    "source_artifacts": ["windows.pslist", "windows.pstree"],
                })

            # --- Rule 2: System Process Parent Hierarchy Spoofing ---
            if name in cls.KNOWN_SYSTEM_PROCESSES and parent_name != "Unknown":
                spec = cls.KNOWN_SYSTEM_PROCESSES[name]
                expected_parents = [ep.lower() for ep in spec["expected_parents"]]
                if parent_name not in expected_parents:
                    findings.append({
                        "rule_id": "MG-PROC-002",
                        "title": f"System Process Parent Hierarchy Spoofing ({name})",
                        "category": "Defense Evasion",
                        "severity": "HIGH",
                        "base_score": 78,
                        "confidence": "HIGH",
                        "risk_score": cls.calculate_finding_risk_score(78, "HIGH"),
                        "process_name": name,
                        "pid": pid,
                        "related_network": None,
                        "mitre_technique": "T1036.005 - Masquerading: Match Legitimate Name or Location",
                        "explanation": f"Core Windows system binary '{name}' (PID: {pid}) was spawned by unexpected parent '{parent_name}' (PPID: {ppid}). Normal Windows boot architecture requires '{name}' to descend strictly from: {', '.join(expected_parents)}. An abnormal parent indicates parent-PID spoofing or malware masquerading.",
                        "evidence": {
                            "process": name,
                            "pid": pid,
                            "abnormal_parent": parent_name,
                            "parent_ppid": ppid,
                            "expected_parents": expected_parents,
                        },
                        "recommendation": "Verify executable on-disk hash, verify digital signature, check memory module listings, and review creation timestamp.",
                        "source_artifacts": ["windows.pslist", "windows.pstree"],
                    })

            # --- Rule 3: Potential Unlinked Process Indicator (PsScan vs PsList) ---
            if p.get("is_unlinked"):
                findings.append({
                    "rule_id": "MG-PROC-003",
                    "title": f"Potential Unlinked Process Indicator ({name})",
                    "category": "Process Anomaly",
                    "severity": "MEDIUM",
                    "base_score": 60,
                    "confidence": "MEDIUM",
                    "risk_score": cls.calculate_finding_risk_score(60, "MEDIUM"),
                    "process_name": name,
                    "pid": pid,
                    "related_network": None,
                    "mitre_technique": "T1014 - Rootkit: Process Unlinking (Potential Indicator)",
                    "explanation": f"Process '{name}' (PID: {pid}) was carved from kernel memory pools via pool tag scanning (psscan) but was absent from the active EPROCESS doubly linked list (pslist). Note: While active rootkits unlink processes via Direct Kernel Object Manipulation (DKOM) to evade detection, recently terminated processes whose pool memory has not yet been reclaimed also naturally exhibit this trait. This indicator is flagged as a suspicious unlinked candidate requiring manual verification rather than a confirmed rootkit.",
                    "evidence": {
                        "process": name,
                        "pid": pid,
                        "ppid": ppid,
                        "offset_virtual": p.get("Offset(V)"),
                        "offset_physical": p.get("Offset(P)"),
                        "source_plugin": "windows.psscan",
                        "indicator_type": "Potential DKOM unlinking or terminated process residual",
                    },
                    "recommendation": "Examine process exit timestamp in psscan output, inspect thread states, and verify kernel driver integrity to distinguish terminated artifacts from DKOM manipulation.",
                    "source_artifacts": ["windows.psscan", "windows.pslist"],
                })

            # --- Rule 4: Process Running from Suspicious Temporary Directory ---
            for pattern, reason in cls.SUSPICIOUS_PATHS:
                if re.search(pattern, cmdline_lower):
                    findings.append({
                        "rule_id": "MG-PROC-004",
                        "title": f"Execution from Suspicious Directory ({name})",
                        "category": "Defense Evasion",
                        "severity": "HIGH",
                        "base_score": 72,
                        "confidence": "MEDIUM",
                        "risk_score": cls.calculate_finding_risk_score(72, "MEDIUM"),
                        "process_name": name,
                        "pid": pid,
                        "related_network": None,
                        "mitre_technique": "T1036 - Masquerading",
                        "explanation": f"Process '{name}' (PID: {pid}) executed from an untrusted user-writeable path ({reason}). Attackers routinely drop and execute initial stagers from these locations to bypass standard application whitelisting.",
                        "evidence": {
                            "process": name,
                            "pid": pid,
                            "command_line": cmdline,
                            "matched_path_rule": reason,
                        },
                        "recommendation": "Check creation timestamp of the dropped file, search for companion dropper logs in user temp files, and analyze binary entropy.",
                        "source_artifacts": ["windows.cmdline"],
                    })
                    break

            # --- Rule 5: Process Name Masquerading / Typo-squatting ---
            for pattern, target_bin in cls.TYPOSQUAT_PATTERNS:
                if re.match(pattern, name):
                    findings.append({
                        "rule_id": "MG-PROC-005",
                        "title": f"Process Name Typo-Squatting Masquerade ({name})",
                        "category": "Defense Evasion",
                        "severity": "HIGH",
                        "base_score": 76,
                        "confidence": "HIGH",
                        "risk_score": cls.calculate_finding_risk_score(76, "HIGH"),
                        "process_name": name,
                        "pid": pid,
                        "related_network": None,
                        "mitre_technique": "T1036.005 - Masquerading: Match Legitimate Name",
                        "explanation": f"Process name '{name}' (PID: {pid}) closely mimics legitimate Windows system binary '{target_bin}'. Typo-squatted names are deliberately chosen by threat actors to fool cursory visual reviews in Task Manager.",
                        "evidence": {
                            "observed_name": name,
                            "mimicked_system_binary": target_bin,
                            "pid": pid,
                            "command_line": cmdline,
                        },
                        "recommendation": "Acquire process memory dump and verify binary PE headers against trusted Microsoft catalog hashes.",
                        "source_artifacts": ["windows.pslist"],
                    })
                    break

            # --- Rule 6: Command-Line Keyword Heuristics ---
            if cmdline:
                matched_rule_ids = set()
                for rule in cls.SUSPICIOUS_CMD_RULES:
                    rule_id = rule["rule_id"]
                    if rule_id in matched_rule_ids:
                        continue
                    kw = rule["keyword"].lower()
                    if kw in cmdline_lower:
                        matched_rule_ids.add(rule_id)
                        # Attempt Base64 preview if encoded command
                        decoded_preview = None
                        if kw in ["-enc", "-encodedcommand"]:
                            decoded_preview = cls.try_decode_base64_powershell(cmdline)

                        findings.append({
                            "rule_id": rule["rule_id"],
                            "title": f"{rule['title']} ({name})",
                            "category": rule["category"],
                            "severity": rule["severity"],
                            "base_score": rule["base_score"],
                            "confidence": rule["confidence"],
                            "risk_score": cls.calculate_finding_risk_score(rule["base_score"], rule["confidence"]),
                            "process_name": name,
                            "pid": pid,
                            "related_network": None,
                            "mitre_technique": rule["mitre"],
                            "explanation": f"Process '{name}' (PID: {pid}) executed with command-line artifact: '{rule['keyword']}'. {rule['desc']}",
                            "evidence": {
                                "process": name,
                                "pid": pid,
                                "flag": rule["keyword"],
                                "command_line": cmdline,
                                "decoded_snippet": decoded_preview,
                            },
                            "recommendation": rule["recommendation"],
                            "source_artifacts": ["windows.cmdline"],
                        })

        return findings

    @classmethod
    def evaluate_network(cls, connections: List[Dict[str, Any]], processes: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        findings = []
        proc_by_pid = {p.get("PID"): p for p in processes if p.get("PID") is not None}

        for conn in connections:
            foreign_port = conn.get("ForeignPort") or conn.get("RemotePort")
            foreign_addr = str(conn.get("ForeignAddr") or conn.get("RemoteAddress") or "").strip()
            local_addr = str(conn.get("LocalAddr") or conn.get("LocalAddress") or "").strip()
            local_port = conn.get("LocalPort")
            pid = conn.get("PID") or conn.get("OwnerPID")
            proto = conn.get("Proto", "TCP")
            state = conn.get("State", "UNKNOWN")

            proc = proc_by_pid.get(pid, {})
            proc_name = (proc.get("ImageFileName") or proc.get("Name") or conn.get("Owner") or "Unknown").lower()

            try:
                foreign_port_num = int(foreign_port) if foreign_port else None
            except (ValueError, TypeError):
                foreign_port_num = None

            # --- Rule 7: Direct Network Socket from Command Shell / Interpreter ---
            shell_names = ["cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe"]
            is_non_local = foreign_addr and foreign_addr not in ["127.0.0.1", "0.0.0.0", "::1", "-", "*", ""]
            if proc_name in shell_names and is_non_local:
                findings.append({
                    "rule_id": "MG-NET-001",
                    "title": f"Interactive Command Shell Socket to Remote Host ({proc_name})",
                    "category": "Command and Control",
                    "severity": "CRITICAL",
                    "base_score": 90,
                    "confidence": "HIGH",
                    "risk_score": cls.calculate_finding_risk_score(90, "HIGH"),
                    "process_name": proc_name,
                    "pid": pid,
                    "related_network": f"{foreign_addr}:{foreign_port_num} ({proto})",
                    "mitre_technique": "T1059.001 - Interactive Reverse Shell",
                    "explanation": f"Command interpreter '{proc_name}' (PID: {pid}) maintains an open network socket connected to remote endpoint {foreign_addr}:{foreign_port_num}. Under normal administrative usage, shells do not communicate directly over network sockets; this behavior is typical of reverse shell access or automated C2 command delivery.",
                    "evidence": {
                        "process": proc_name,
                        "pid": pid,
                        "remote_endpoint": f"{foreign_addr}:{foreign_port_num}",
                        "local_endpoint": f"{local_addr}:{local_port}",
                        "state": state,
                        "protocol": proto,
                    },
                    "recommendation": "Immediately terminate the remote connection, capture a process memory dump, block remote IP {foreign_addr} at network perimeter, and inspect user session.",
                    "source_artifacts": ["windows.netscan"],
                })

            # --- Rule 8: Outbound Connection to Known Penetration Testing / C2 Port ---
            if foreign_port_num in cls.SUSPICIOUS_C2_PORTS:
                port_desc = cls.SUSPICIOUS_C2_PORTS[foreign_port_num]
                findings.append({
                    "rule_id": "MG-NET-002",
                    "title": f"Connection to Suspicious Exploitation / C2 Port ({foreign_port_num})",
                    "category": "Command and Control",
                    "severity": "HIGH",
                    "base_score": 78,
                    "confidence": "HIGH",
                    "risk_score": cls.calculate_finding_risk_score(78, "HIGH"),
                    "process_name": proc_name,
                    "pid": pid,
                    "related_network": f"{foreign_addr}:{foreign_port_num}",
                    "mitre_technique": "T1071 - Application Layer Protocol",
                    "explanation": f"Process '{proc_name}' (PID: {pid}) holds a socket to remote destination {foreign_addr} on port {foreign_port_num} ({port_desc}). This port is not associated with legitimate enterprise services and is commonly used by default C2 listeners such as Metasploit, Cobalt Strike, or Netcat.",
                    "evidence": {
                        "process": proc_name,
                        "pid": pid,
                        "remote_ip": foreign_addr,
                        "remote_port": foreign_port_num,
                        "port_description": port_desc,
                        "socket_state": state,
                    },
                    "recommendation": "Correlate remote IP address against threat intelligence feeds, inspect network perimeter firewall logs, and dump process memory.",
                    "source_artifacts": ["windows.netscan"],
                })

        return findings

    @classmethod
    def evaluate_malfind(cls, malfind_hits: List[Dict[str, Any]], processes: List[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        findings = []
        proc_by_pid = {}
        if processes:
            proc_by_pid = {p.get("PID"): p for p in processes if p.get("PID") is not None}

        for hit in malfind_hits:
            pid = hit.get("PID")
            proc_name = hit.get("Process") or hit.get("Name")
            if not proc_name and pid in proc_by_pid:
                proc_name = proc_by_pid[pid].get("ImageFileName") or proc_by_pid[pid].get("Name")
            proc_name = (proc_name or "Unknown").lower()

            protection = hit.get("Protection") or hit.get("Protect") or "PAGE_EXECUTE_READWRITE"
            start_vpn = hit.get("Start VPN") or hit.get("StartVPN") or hit.get("VadTag")
            end_vpn = hit.get("End VPN") or hit.get("EndVPN")
            hexdump = hit.get("Hexdump") or ""
            disasm = hit.get("Disasm") or ""

            is_rwx = "EXECUTE_READWRITE" in protection.upper()
            base_score = 92 if is_rwx else 75
            severity = "CRITICAL" if is_rwx else "HIGH"

            # Check for shellcode clues in hexdump / disasm
            evidence_details = {
                "process": proc_name,
                "pid": pid,
                "protection": protection,
                "start_vpn": start_vpn,
                "end_vpn": end_vpn,
                "commit_charge": hit.get("CommitCharge"),
                "tag": hit.get("Tag", "VadS"),
            }
            if hexdump:
                evidence_details["hexdump_snippet"] = hexdump[:300]
            if disasm:
                evidence_details["disasm_snippet"] = disasm[:300]

            findings.append({
                "rule_id": "MG-MEM-001",
                "title": f"Injected / RWX Memory Region Detected in Process ({proc_name})",
                "category": "Process Injection",
                "severity": severity,
                "base_score": base_score,
                "confidence": "HIGH",
                "risk_score": cls.calculate_finding_risk_score(base_score, "HIGH"),
                "process_name": proc_name,
                "pid": pid,
                "related_network": None,
                "mitre_technique": "T1055 - Process Injection",
                "explanation": f"Volatility malfind discovered an unbacked, private memory allocation with executable protection '{protection}' in process '{proc_name}' (PID: {pid}) at range {start_vpn} - {end_vpn}. Legitimate compilers and OS loaders rarely assign write and execute permissions simultaneously to private memory without disk backing; this is the primary mechanism of reflective DLL injection and shellcode delivery.",
                "evidence": evidence_details,
                "recommendation": "Carve the memory segment using Volatility vadinfo/vaddump, analyze disassembly for API hashing or syscall stubs, and check for thread execution hijacking.",
                "source_artifacts": ["windows.malware.malfind"],
            })

        return findings

    @classmethod
    def correlate_threats(
        cls,
        findings: List[Dict[str, Any]],
        processes: List[Dict[str, Any]],
        connections: List[Dict[str, Any]],
        malfind_hits: List[Dict[str, Any]] = None,
    ) -> List[Dict[str, Any]]:
        """
        Multi-Vector Correlation Engine:
        Analyzes findings grouped by PID. When a single process exhibits multiple distinct
        threat categories (e.g. Memory Injection + C2 Socket, or DKOM Hidden + Suspicious CmdLine),
        a composite Correlated Finding is synthesized.
        """
        if not findings:
            return []

        # Group findings by PID
        findings_by_pid: Dict[int, List[Dict[str, Any]]] = {}
        for f in findings:
            pid = f.get("pid")
            if pid is not None:
                findings_by_pid.setdefault(pid, []).append(f)

        correlated_findings: List[Dict[str, Any]] = list(findings)

        # Look for multi-vector threat patterns on each PID
        for pid, p_findings in findings_by_pid.items():
            categories = {f.get("category") for f in p_findings if f.get("category")}
            # If 2 or more distinct threat categories coincide on the same PID:
            if len(categories) >= 2:
                proc_name = p_findings[0].get("process_name", "Unknown")
                correlated_categories = list(categories)
                vector_names = " + ".join(correlated_categories)

                # Collect related network endpoint if any finding has it
                net_endpoint = next((f.get("related_network") for f in p_findings if f.get("related_network")), None)

                composite_rule_id = f"MG-CORR-PID-{pid}"
                composite_title = f"Multi-Vector Correlated Threat on Process {proc_name} (PID: {pid})"
                composite_risk = 98

                correlated_findings.append({
                    "rule_id": composite_rule_id,
                    "title": composite_title,
                    "category": "Correlated Multi-Vector Attack",
                    "severity": "CRITICAL",
                    "base_score": composite_risk,
                    "confidence": "HIGH",
                    "risk_score": cls.calculate_finding_risk_score(composite_risk, "HIGH"),
                    "process_name": proc_name,
                    "pid": pid,
                    "related_network": net_endpoint,
                    "mitre_technique": "T1055 / T1071 - Correlated Multi-Stage Intrusion",
                    "explanation": f"Correlation Engine identified {len(p_findings)} independent threat detections converging on process '{proc_name}' (PID: {pid}) across {len(categories)} distinct attack categories ({vector_names}). Multiple synchronized indicators on a single process eliminate false positive likelihood and indicate an active, multi-stage compromise.",
                    "evidence": {
                        "process": proc_name,
                        "pid": pid,
                        "converging_categories": correlated_categories,
                        "individual_rule_ids": [f.get("rule_id") for f in p_findings],
                        "individual_titles": [f.get("title") for f in p_findings],
                    },
                    "recommendation": "Priority 1 Containment: Terminate process, disconnect host from network, collect full RAM and disk triage, and investigate all child processes and credentials accessed.",
                    "source_artifacts": list({art for f in p_findings for art in f.get("source_artifacts", [])}),
                    "is_correlated": True,
                })

        # Deduplicate identical rule_id + pid combinations
        seen_keys = set()
        unique_findings = []
        for f in correlated_findings:
            key = (f.get("rule_id"), f.get("pid"), f.get("title"))
            if key not in seen_keys:
                seen_keys.add(key)
                unique_findings.append(f)

        return unique_findings

    @classmethod
    def try_decode_base64_powershell(cls, cmdline: str) -> Optional[str]:
        """Attempt safe heuristic extraction and UTF-16LE / ASCII decoding of Base64 PowerShell command strings."""
        try:
            tokens = cmdline.split()
            for i, token in enumerate(tokens):
                if token.lower() in ["-enc", "-encodedcommand", "-e"] and i + 1 < len(tokens):
                    b64_candidate = tokens[i + 1].strip("'\"")
                    # Pad if needed
                    padding = len(b64_candidate) % 4
                    if padding != 0:
                        b64_candidate += "=" * (4 - padding)
                    decoded_bytes = base64.b64decode(b64_candidate)
                    # PowerShell Base64 is usually UTF-16LE
                    try:
                        decoded_str = decoded_bytes.decode("utf-16le")
                    except UnicodeDecodeError:
                        decoded_str = decoded_bytes.decode("utf-8", errors="ignore")
                    clean = "".join(c for c in decoded_str if c.isprintable() or c in "\n\r\t")
                    return clean[:300] if clean else None
        except Exception:
            return None
        return None
