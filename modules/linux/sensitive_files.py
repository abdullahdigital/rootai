from modules.linux.base import LinuxModule
from core.executor import Executor
from core.logger import Logger
from core.validator import Validator
from typing import Dict, Any, List
import os

class SensitiveFiles(LinuxModule):
    def __init__(self, logger: Logger, executor: Executor, validator: Validator, config: Dict[str, Any]):
        super().__init__(
            logger=logger,
            executor=executor,
            validator=validator,
            config=config,
            module_name="SensitiveFiles",
            technique_id=14, # Continuing from technique_id 13 for ssh_keys.py
            description="Detects sensitive system files with insecure permissions that could lead to privilege escalation."
        )
        self.findings: List[Dict[str, Any]] = []
        self.exploitable_findings: List[Dict[str, Any]] = []

        self.sensitive_file_paths = [
            "/etc/shadow",
            "/etc/passwd",
            "/etc/sudoers",
            "/etc/sudoers.d/*",
            "/var/log/auth.log",
            "/var/log/syslog",
            "/root/.bashrc",
            "/root/.profile"
        ]

    def _log_finding(self, **kwargs) -> None:
        self.logger.warning(f"Found sensitive file with insecure permissions: {kwargs.get('description')}")
        self.findings.append(kwargs)

    def check(self) -> bool:
        self.logger.info("Scanning for sensitive files with insecure permissions...")
        found_any = False

        for file_pattern in self.sensitive_file_paths:
            if self.validator.is_safe_pattern(file_pattern):
                find_command = f"find {file_pattern} -type f 2>/dev/null"
                file_output = self.executor.execute_safe_command(find_command)
                if file_output.get("stdout"):
                    target_files = file_output["stdout"].strip().splitlines()
                    for file in target_files:
                        if self.validator.is_safe_path(file):
                            # Check file permissions
                            permissions_command = f"stat -c '%a %U %G' {file}"
                            permissions_output = self.executor.execute_safe_command(permissions_command)
                            if permissions_output.get("stdout"):
                                mode, owner, group = permissions_output["stdout"].strip().split()
                                filename = os.path.basename(file)

                                # Specific checks for highly sensitive files
                                if filename == "shadow":
                                    # /etc/shadow should only be readable by root
                                    if int(mode, 8) & 0o077 != 0: # Check if group or others have any permissions
                                        self._log_finding(
                                            type="Critical Sensitive File Exposure",
                                            description=f"Restricted file {file} has insecure permissions (mode: {mode}, owner: {owner}, group: {group}). Low-privileged access could leak password hashes.",
                                            file=file,
                                            permissions=mode,
                                            severity="critical"
                                        )
                                        found_any = True
                                elif filename == "sudoers" or filename.endswith(".sudoers"):
                                    # /etc/sudoers and files in /etc/sudoers.d should only be readable by root
                                    if int(mode, 8) & 0o077 != 0: # Check if group or others have any permissions
                                        self._log_finding(
                                            type="Critical Sensitive File Exposure",
                                            description=f"Restricted file {file} has insecure permissions (mode: {mode}, owner: {owner}, group: {group}). Low-privileged access could allow unauthorized modification of sudo rules.",
                                            file=file,
                                            permissions=mode,
                                            severity="critical"
                                        )
                                        found_any = True
                                else:
                                    # General check for other sensitive files: world-writable or group-writable if not owned by root
                                    if (int(mode, 8) & 0o002 != 0) or (int(mode, 8) & 0o020 != 0 and owner != "root"):
                                        self._log_finding(
                                            type="Sensitive File Insecure Permissions",
                                            description=f"Sensitive file {file} has group/other write access (mode: {mode}, owner: {owner}, group: {group}). Unauthorized modification could lead to privilege escalation.",
                                            file=file,
                                            permissions=mode,
                                            severity="high"
                                        )
                                        found_any = True
        return found_any

    def analyze(self) -> Dict[str, Any]:
        self.logger.info("Analyzing collected sensitive file findings...")
        analysis_results = {
            "exploitable": False,
            "ai_context": "",
            "recommendations": []
        }

        if not self.findings:
            analysis_results["ai_context"] = self._generate_ai_context(
                "No sensitive files with insecure permissions found."
            )
            return analysis_results

        exploitable_found = False
        for finding in self.findings:
            exploit_suggestion = ""
            if finding["type"] == "Critical Sensitive File Exposure":
                exploit_suggestion = f"The file {finding['file']} has critical insecure permissions (mode: {finding['permissions']}). An attacker could read its contents (e.g., /etc/shadow for password hashes) or modify it (e.g., /etc/sudoers for sudo access) to gain root privileges. Specific action depends on the file: for shadow, read hashes; for sudoers, add a new rule."
                exploitable_found = True
            elif finding["type"] == "Sensitive File Insecure Permissions":
                exploit_suggestion = f"The file {finding['file']} has insecure permissions (mode: {finding['permissions']}). An attacker could modify its contents to achieve privilege escalation, depending on the file's purpose (e.g., modifying a script executed by root, or injecting malicious code into a configuration file)."
                exploitable_found = True

            self.exploitable_findings.append({
                "type": finding["type"],
                "severity": finding["severity"],
                "description": finding["description"],
                "exploit": exploit_suggestion,
                "confidence": "high"
            })

        analysis_results["exploitable"] = exploitable_found
        analysis_results["ai_context"] = self._generate_ai_context(
            f"Identified {len(self.exploitable_findings)} potentially exploitable sensitive file permission issues. "
            f"Highest severity: {max([f['severity'] for f in self.exploitable_findings], key=self._severity_to_int) if self.exploitable_findings else 'none'}."
        )
        analysis_results["recommendations"] = self._generate_recommendations(self.exploitable_findings)
        return analysis_results

    def recommend(self) -> Dict[str, Any]:
        if not self.exploitable_findings:
            if self.findings:
                return {
                    'action': 'investigate',
                    'target': 'Raw sensitive file findings',
                    'technique': 'Review the raw findings for potential sensitive file misconfigurations not classified as immediately exploitable.',
                    'confidence': 'medium',
                    'safe_mode_allowed': True
                }
            else:
                return {'action': 'monitor', 'reason': 'No sensitive files with insecure permissions found.'}

        critical_findings = [f for f in self.exploitable_findings if f['severity'] == 'critical']
        high_findings = [f for f in self.exploitable_findings if f['severity'] == 'high']

        if critical_findings:
            target_finding = critical_findings[0]
            return {
                'action': 'exploit',
                'target': f"Critical File: {target_finding['file']} ({target_finding['type']})",
                'technique': target_finding['exploit'],
                'confidence': 'high',
                'safe_mode_allowed': False # Exploiting sensitive files can be destructive
            }
        elif high_findings:
            target_finding = high_findings[0]
            return {
                'action': 'exploit',
                'target': f"High Severity File: {target_finding['file']} ({target_finding['type']})",
                'technique': target_finding['exploit'],
                'confidence': 'high',
                'safe_mode_allowed': False # Exploiting sensitive files can be destructive
            }
        else:
            medium_findings = [f for f in self.exploitable_findings if f['severity'] == 'medium']
            if medium_findings:
                target_finding = medium_findings[0]
                return {
                    'action': 'investigate',
                    'target': f"Medium Severity File: {target_finding['file']} ({target_finding['type']})",
                    'technique': target_finding['exploit'],
                    'confidence': 'medium',
                    'safe_mode_allowed': True # Investigation is safe
                }

        return {'action': 'monitor', 'reason': 'Low severity sensitive file findings only.'}

    def _severity_to_int(self, severity: str) -> int:
        return {"low": 0, "medium": 1, "high": 2, "critical": 3}.get(severity.lower(), -1)
