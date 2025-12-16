from modules.linux.base import Module
from core.executor import Executor
from utils.logger import Logger
from core.validator import Validator
from typing import Dict, Any

class FormatString(Module):
    def __init__(self, logger: Logger, executor: Executor, validator: Validator, config: Dict[str, Any]):
        super().__init__(logger, executor, validator, config, "FormatString")
        self.description = "Identifies binaries potentially vulnerable to format string bugs."
        self.target_paths = [
            "/usr/bin",
            "/usr/local/bin",
            "/sbin",
            "/usr/sbin",
            "/opt"
        ]

    def _check_privilege_escalation(self) -> None:
        self.logger.info("Scanning for binaries potentially vulnerable to format string bugs...")

        for path in self.target_paths:
            if self.validator.is_safe_path(path):
                # Find executable files in target paths
                find_executables_command = f"find {path} -type f -executable 2>/dev/null"
                executables_output = self.executor.execute_command(find_executables_command)

                if executables_output.get("stdout"):
                    executables = executables_output["stdout"].strip().splitlines()
                    for binary in executables:
                        if self.validator.is_safe_path(binary):
                            # Heuristic: Check for common functions that might be vulnerable (e.g., printf, sprintf, syslog)
                            # This is a very basic check and requires further manual analysis.
                            strings_command = f"strings -a {binary} | grep -E 'printf|sprintf|syslog|fprintf' 2>/dev/null"
                            strings_output = self.executor.execute_command(strings_command)

                            if strings_output.get("stdout"):
                                self.results["potential_vectors"].append({
                                    "type": "Potential Format String Vulnerability",
                                    "description": f"Binary {binary} contains format string functions (e.g., printf, sprintf). This could indicate a potential format string vulnerability if user-controlled input is passed directly to these functions without proper sanitization. Manual analysis is required.",
                                    "file": binary,
                                    "matched_strings": strings_output["stdout"].strip().splitlines(),
                                    "severity": "Medium"
                                })
                                self.logger.warning(f"Potential format string vulnerability in: {binary}")

        self.logger.info("Format string vulnerability scan completed.")
