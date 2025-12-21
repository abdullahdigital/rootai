from modules.linux.base import LinuxModule
from core.executor import Executor
from utils.logger import Logger
from core.validator import Validator
from typing import Dict, Any, List

class PAMModules(LinuxModule):
    def __init__(self, logger: Logger, executor: Executor, validator: Validator, config: Dict[str, Any], module_name: str, technique_id: int = 1012):
        super().__init__(
            logger=logger,
            executor=executor,
            validator=validator,
            config=config,
            module_name=module_name,
            technique_id=technique_id,
            description="Detects insecure PAM (Pluggable Authentication Modules) configurations."
        )
        self.exploitable_findings: List[Dict[str, Any]] = []
        self.pam_config_paths = [
            "/etc/pam.d/*",
            "/etc/pam.conf"
        ]

    def check(self) -> bool:
        self.logger.info("Scanning for insecure PAM configurations...")
        
        for config_path_pattern in self.pam_config_paths:
            find_command = f"find {config_path_pattern} -type f 2>/dev/null"
            find_output = self.executor.run_command(find_command)
            if find_output.get("stdout"):
                for pam_file in find_output["stdout"].strip().splitlines():
                    if self.validator.validate_path(pam_file):
                        # Check for world-writable PAM files
                        permissions_command = f"stat -c '%a %U %G' {pam_file}"
                        permissions_output = self.executor.run_command(permissions_command)
                        if permissions_output.get("stdout"):
                            mode, owner, group = permissions_output["stdout"].strip().split()
                            if int(mode[-1]) >= 2: # World-writable
                                self.exploitable_findings.append({
                                    "type": "World-Writable PAM File",
                                    "description": f"PAM configuration file {pam_file} is world-writable (mode: {mode}). An attacker could modify this file to bypass authentication or gain elevated privileges.",
                                    "file": pam_file,
                                    "permissions": mode,
                                    "owner": owner,
                                    "group": group,
                                    "severity": "Critical"
                                })
                                self.logger.critical(f"World-writable PAM file: {pam_file}")

                        # Check for insecure PAM modules (e.g., pam_unix.so without shadow, pam_permit.so)
                        file_content = self.executor.run_command(f"cat {pam_file}", shell=True).get("stdout", "")
                        if "pam_unix.so" in file_content and "shadow" not in file_content:
                            self.exploitable_findings.append({
                                "type": "Insecure pam_unix.so Configuration",
                                "description": f"PAM file {pam_file} uses pam_unix.so without 'shadow' option, potentially allowing password hashes to be read from /etc/passwd.",
                                "file": pam_file,
                                "severity": "High"
                            })
                            self.logger.warning(f"Insecure pam_unix.so config in {pam_file}")
                        
                        if "pam_permit.so" in file_content:
                            self.exploitable_findings.append({
                                "type": "pam_permit.so Module Used",
                                "description": f"PAM file {pam_file} uses pam_permit.so, which unconditionally grants access. This is highly insecure if not used in very specific, controlled contexts.",
                                "file": pam_file,
                                "severity": "Critical"
                            })
                            self.logger.critical(f"pam_permit.so found in {pam_file}")

        return len(self.exploitable_findings) > 0

    def analyze(self) -> Dict[str, Any]:
        self.logger.info("Analyzing collected PAM module findings...")
        if not self.exploitable_findings:
            return {
                "exploitable": False,
                "ai_context": self._generate_ai_context("No PAM module vulnerabilities found."),
                "recommendations": []
            }

        analysis_results = {
            "exploitable": True,
            "ai_context": self._generate_ai_context(
                f"Identified {len(self.exploitable_findings)} potentially exploitable PAM configurations. "
                f"Highest severity: {max([f['severity'] for f in self.exploitable_findings], key=self._severity_to_int) if self.exploitable_findings else 'none'}."
            ),
            "recommendations": self._generate_recommendations(self.exploitable_findings)
        }
        return analysis_results

    def recommend(self) -> Dict[str, Any]:
        if not self.exploitable_findings:
            return {"action": "None", "reason": "No exploitable PAM module vulnerabilities found."}

        return self._generate_recommendations(self.exploitable_findings)

    def _severity_to_int(self, severity: str) -> int:
        return {"low": 0, "medium": 1, "high": 2, "critical": 3}.get(severity.lower(), -1)


