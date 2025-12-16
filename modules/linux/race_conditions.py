from modules.linux.base import Module
from core.executor import Executor
from utils.logger import Logger
from core.validator import Validator
from typing import Dict, Any

class RaceConditions(Module):
    def __init__(self, logger: Logger, executor: Executor, validator: Validator, config: Dict[str, Any]):
        super().__init__(logger, executor, validator, config, "RaceConditions")
        self.description = "Detects potential race conditions in temporary file creation or other sensitive operations."
        self.temp_dirs = ["/tmp", "/var/tmp", "/dev/shm"]

    def _check_privilege_escalation(self) -> None:
        self.logger.info("Checking for potential race conditions...")

        # Look for world-writable sticky bit directories where temporary files might be created
        for temp_dir in self.temp_dirs:
            if self.validator.is_safe_path(temp_dir):
                permissions_command = f"stat -c '%a' {temp_dir}"
                permissions_output = self.executor.execute_command(permissions_command)
                if permissions_output.get("stdout"):
                    mode = permissions_output["stdout"].strip()
                    # Check for world-writable and sticky bit set (e.g., 1777)
                    if mode.startswith("1") and int(mode[2]) >= 6: # Sticky bit and world-writable
                        self.results["potential_vectors"].append({
                            "type": "Insecure Temporary Directory Permissions",
                            "description": f"The temporary directory {temp_dir} is world-writable with the sticky bit set (mode: {mode}). This is common, but if not handled carefully by applications, it can lead to race conditions (e.g., symlink attacks) during temporary file creation.",
                            "file": temp_dir,
                            "permissions": mode,
                            "severity": "Medium"
                        })
                        self.logger.warning(f"Potential race condition vector in {temp_dir} (mode: {mode})")

        # Search for scripts that create temporary files insecurely (e.g., mktemp without -u)
        # This is a complex heuristic and might require more advanced analysis or specific patterns.
        # For now, we'll focus on common insecure patterns in /usr/local/bin or /opt/scripts
        self.logger.debug("Searching for scripts that might create temporary files insecurely...")
        script_search_paths = ["/usr/local/bin", "/opt/scripts", "/etc/cron.d"]
        for search_path in script_search_paths:
            if self.validator.is_safe_path(search_path):
                find_scripts_command = f"find {search_path} -type f -name '*.sh' -o -name '*.py' 2>/dev/null"
                scripts_output = self.executor.execute_command(find_scripts_command)
                if scripts_output.get("stdout"):
                    scripts = scripts_output["stdout"].strip().splitlines()
                    for script in scripts:
                        if self.validator.is_safe_path(script):
                            # Look for patterns like 'mktemp /tmp/file.XXXXXX' without -u or similar insecure temp file creation
                            grep_insecure_mktemp = f"grep -E 'mktemp\s+[^\s]+\.XXXXXX' {script} 2>/dev/null"
                            grep_output = self.executor.execute_command(grep_insecure_mktemp)
                            if grep_output.get("stdout"):
                                self.results["potential_vectors"].append({
                                    "type": "Insecure Temporary File Creation in Script",
                                    "description": f"Script {script} appears to create temporary files insecurely. This could be vulnerable to race conditions.",
                                    "file": script,
                                    "matches": grep_output["stdout"].strip(),
                                    "severity": "High"
                                })
                                self.logger.warning(f"Insecure temp file creation in script: {script}")

        self.logger.info("Race condition check completed.")
