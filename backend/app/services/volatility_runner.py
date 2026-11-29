import json
import os
import shutil
import sys
import asyncio
from pathlib import Path
from typing import Dict, Any, List, Optional
from datetime import datetime, timezone
from app.core.config import settings
from app.core.logging import logger

class VolatilityRunner:
    """Manages execution of Volatility 3 plugins against memory dumps and parses output."""

    REQUIREMENT_ERROR_PATTERNS = [
        "Unable to validate the plugin requirements",
        "Unsatisfied requirement",
        "A translation layer requirement was not fulfilled",
        "A symbol table requirement was not fulfilled",
        "No suitable symbol table was found",
        "Memory image not valid",
        "Invalid memory image",
        "No suitable kernel symbol table found",
        "Symbols path does not contain valid ISF files",
        "Cannot find symbol table",
    ]

    @classmethod
    def get_volatility_executable(cls) -> Optional[str]:
        """
        Dynamically locates the Volatility 3 executable across environments:
        1. Checks explicitly configured setting / env var (settings.VOLATILITY_BIN).
        2. Searches system PATH via shutil.which for 'vol' and 'vol.exe'.
        3. Checks the active Python environment's Scripts directory.
        4. Scans user AppData and Windows Store Python local package scripts.
        Returns the valid path or command name, or None if unavailable.
        """
        configured = (settings.VOLATILITY_BIN or os.environ.get("VOLATILITY_BIN", "")).strip()
        if configured:
            if os.path.exists(configured):
                return configured
            which_conf = shutil.which(configured)
            if which_conf:
                return which_conf

        # 2. Check system PATH
        for binary_name in ["vol", "vol.exe"]:
            found = shutil.which(binary_name)
            if found:
                return found

        # 3. Check active Python environment's Scripts folder
        python_dir = Path(sys.executable).parent
        scripts_candidates = [
            python_dir / "Scripts" / "vol.exe",
            python_dir / "Scripts" / "vol",
            python_dir / "vol.exe",
        ]
        for candidate in scripts_candidates:
            if candidate.exists():
                return str(candidate)

        # 4. Check common Windows user and AppData scripts locations
        appdata = os.environ.get("APPDATA", "")
        localappdata = os.environ.get("LOCALAPPDATA", "")
        search_dirs = []

        if localappdata:
            # Python Software Foundation store packages
            store_packages = list(Path(localappdata).glob("Packages/PythonSoftwareFoundation.*/LocalCache/local-packages/*/Scripts/vol.exe"))
            search_dirs.extend(store_packages)
            # Standard local programs
            search_dirs.extend(list(Path(localappdata).glob("Programs/Python/*/Scripts/vol.exe")))

        if appdata:
            search_dirs.extend(list(Path(appdata).glob("Python/*/Scripts/vol.exe")))

        for candidate in search_dirs:
            if candidate.exists():
                return str(candidate)

        return None

    @classmethod
    async def run_plugin(
        cls,
        image_path: str,
        plugin: str,
        output_dir: Optional[Path] = None,
        timeout: int = 300,
    ) -> Dict[str, Any]:
        """
        Executes a Volatility 3 plugin against the target image using JSON renderer.
        Uses -q (--quiet) to suppress progress logging and cleanly capture JSON output.
        Returns execution metadata, exit code, and parsed JSON records.
        """
        vol_bin = cls.get_volatility_executable()
        started_at = datetime.now(timezone.utc)

        if not vol_bin:
            logger.error("Volatility 3 executable not found on system.")
            return {
                "success": False,
                "plugin": plugin,
                "exit_code": -1,
                "raw_output_path": None,
                "records_count": 0,
                "records": [],
                "error": "Volatility 3 executable ('vol' / 'vol.exe') could not be discovered on this host. Please ensure volatility3 is installed and accessible via PATH or configured in .env.",
                "started_at": started_at,
                "completed_at": datetime.now(timezone.utc),
            }

        # Check if memory dump file physically exists
        if not Path(image_path).exists():
            logger.error(f"Target memory image does not exist: {image_path}")
            return {
                "success": False,
                "plugin": plugin,
                "exit_code": -1,
                "raw_output_path": None,
                "records_count": 0,
                "records": [],
                "error": f"Evidence memory dump file does not exist at path: {image_path}",
                "started_at": started_at,
                "completed_at": datetime.now(timezone.utc),
            }

        # Use -q for quiet output (suppresses progress bar console spam)
        cmd = [
            vol_bin,
            "-q",
            "-f", str(image_path),
            "-r", "json",
            plugin
        ]

        logger.info(f"Executing Volatility 3: {' '.join(cmd)}")

        raw_output = ""
        error_output = ""
        exit_code = -1
        records: List[Dict[str, Any]] = []

        try:
            try:
                process = await asyncio.create_subprocess_exec(
                    *cmd,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE
                )
            except (OSError, FileNotFoundError):
                # Fallback to shell execution on Windows
                shell_cmd = ' '.join(f'"{c}"' if ' ' in str(c) else str(c) for c in cmd)
                process = await asyncio.create_subprocess_shell(
                    shell_cmd,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE
                )

            stdout_bytes, stderr_bytes = await asyncio.wait_for(
                process.communicate(),
                timeout=timeout
            )
            exit_code = process.returncode or 0
            raw_output = stdout_bytes.decode("utf-8", errors="replace")
            error_output = stderr_bytes.decode("utf-8", errors="replace")

        except asyncio.TimeoutError:
            logger.error(f"Plugin {plugin} timed out after {timeout} seconds")
            if 'process' in locals():
                try:
                    process.kill()
                except Exception:
                    pass
            return {
                "success": False,
                "plugin": plugin,
                "exit_code": -1,
                "error": f"Execution timed out after {timeout} seconds",
                "raw_output_path": None,
                "records_count": 0,
                "records": [],
                "started_at": started_at,
                "completed_at": datetime.now(timezone.utc),
            }
        except Exception as e:
            logger.error(f"Failed to execute Volatility plugin {plugin}: {repr(e)}")
            return {
                "success": False,
                "plugin": plugin,
                "exit_code": -1,
                "error": str(e) or repr(e),
                "raw_output_path": None,
                "records_count": 0,
                "records": [],
                "started_at": started_at,
                "completed_at": datetime.now(timezone.utc),
            }

        completed_at = datetime.now(timezone.utc)

        # Check for Volatility requirement failures in stdout or stderr
        combined_output = f"{raw_output}\n{error_output}"
        detected_requirement_error = None
        for pattern in cls.REQUIREMENT_ERROR_PATTERNS:
            if pattern in combined_output:
                detected_requirement_error = (
                    "Translation layer / kernel symbol requirement not fulfilled. "
                    "The target file is either corrupted, incompatible, or not a recognized Windows RAM image."
                )
                break

        # Parse JSON output
        parsed = False
        try:
            cleaned = raw_output.strip()
            if cleaned.startswith("[") and cleaned.endswith("]"):
                records = json.loads(cleaned)
                parsed = True
            elif cleaned.startswith("{") and cleaned.endswith("}"):
                records = [json.loads(cleaned)]
                parsed = True
            else:
                first_bracket = cleaned.find("[")
                last_bracket = cleaned.rfind("]")
                if first_bracket != -1 and last_bracket != -1 and last_bracket > first_bracket:
                    json_str = cleaned[first_bracket:last_bracket + 1]
                    records = json.loads(json_str)
                    parsed = True
        except Exception as parse_err:
            logger.warning(f"Could not parse JSON from {plugin}: {str(parse_err)}")

        # Determine real forensic success:
        # 1. No requirement errors
        # 2. JSON parsed
        # 3. If exit code is non-zero and no records were parsed, it's a failure
        is_success = False
        final_error = None

        if detected_requirement_error:
            is_success = False
            final_error = detected_requirement_error
        elif parsed and (exit_code == 0 or len(records) > 0):
            is_success = True
        else:
            is_success = False
            final_error = error_output.strip() or raw_output.strip() or f"Process exited with code {exit_code}"

        # Save raw output for forensic audit trail
        saved_file = None
        if output_dir:
            output_dir.mkdir(parents=True, exist_ok=True)
            safe_plugin = plugin.replace(".", "_")
            out_file = output_dir / f"{safe_plugin}_{int(started_at.timestamp())}.json"
            try:
                with open(out_file, "w", encoding="utf-8") as f:
                    f.write(raw_output if raw_output else json.dumps(records, indent=2))
                saved_file = str(out_file)
            except Exception as e:
                logger.error(f"Failed to save raw output: {str(e)}")

        return {
            "success": is_success,
            "plugin": plugin,
            "exit_code": exit_code,
            "raw_output_path": saved_file,
            "records_count": len(records),
            "records": records,
            "error": final_error,
            "started_at": started_at,
            "completed_at": completed_at,
        }
