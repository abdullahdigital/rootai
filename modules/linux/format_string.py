from modules.linux.base import LinuxModule
from core.executor import Executor
from core.validator import Validator
from utils.logger import Logger
from typing import Dict, Any, List

class FormatString(LinuxModule):
    def __init__(self, logger: Logger, executor: Executor, validator: Validator, config: Dict[str, Any], module_name: str, technique_id: int = 1017):
        super().__init__(
            logger=logger,
            executor=executor,
            validator=validator,
            config=config,
            module_name=module_name,
            technique_id=technique_id,
            description="Identifies binaries potentially vulnerable to format string bugs."
        )
        self.exploitable_findings: List[Dict[str, Any]] = []
        self.target_paths = [
            "/usr/bin",
            "/usr/local/bin",
            "/sbin",
            "/usr/sbin",
            "/opt"
        ]

    def check(self) -> bool:
        self.logger.info("Scanning for binaries potentially vulnerable to format string bugs...")
        self.exploitable_findings = []

        for path in self.target_paths:
            if self.validator.is_safe_path(path):
                # Find executable files in target paths
                find_executables_command = f"find {path} -type f -executable 2>/dev/null"
                executables_output = self.executor.run_command(find_executables_command)

                if executables_output.get("stdout"):
                    executables = executables_output["stdout"].strip().splitlines()
                    for binary in executables:
                        if self.validator.is_safe_path(binary):
                            # Heuristic: Check for common functions that might be vulnerable (e.g., printf, sprintf, syslog)
                            # This is a very basic check and requires further manual analysis.
                            strings_command = f"strings -a {binary} | grep -E 'printf|sprintf|syslog|fprintf' 2>/dev/null"
                            strings_output = self.executor.run_command(strings_command)

                            if strings_output.get("stdout"):
                                self.exploitable_findings.append({
                                    "type": "Potential Format String Vulnerability",
                                    "description": f"Binary {binary} contains format string functions (e.g., printf, sprintf). This could indicate a potential format string vulnerability if user-controlled input is passed directly to these functions without proper sanitization. Manual analysis is required.",
                                    "file": binary,
                                    "matched_strings": strings_output["stdout"].strip().splitlines(),
                                    "severity": "Medium"
                                })
                                self.logger.warning(f"Potential format string vulnerability in: {binary}")

        self.logger.info("Format string vulnerability scan completed.")
        return len(self.exploitable_findings) > 0
    def analyze(self) -> Dict[str, Any]:
        self.logger.info("Analyzing collected format string findings...")
        if not self.exploitable_findings:
            return {
                "exploitable": False,
                "ai_context": self._generate_ai_context("No potential format string vulnerabilities found."),
                "recommendations": []
            }

        analysis_results = {
            "exploitable": True,
            "ai_context": self._generate_ai_context(
                f"Identified {len(self.exploitable_findings)} potentially exploitable format string vulnerabilities. "
                f"Highest severity: {max([f['severity'] for f in self.exploitable_findings], key=self._severity_to_int) if self.exploitable_findings else 'none'}."
            ),
            "recommendations": self._generate_recommendations(self.exploitable_findings)
        }
        return analysis_results
    def recommend(self) -> Dict[str, Any]:
        if not self.exploitable_findings:
            return {"action": "None", "reason": "No potential format string vulnerabilities found."}

        return self._generate_recommendations(self.exploitable_findings)

    def _severity_to_int(self, severity: str) -> int:
        return {"low": 0, "medium": 1, "high": 2, "critical": 3}.get(severity.lower(), -1)
