from modules.linux.base import LinuxModule
from utils.logger import Logger
from core.executor import Executor
from core.validator import Validator

from typing import Dict, Any

class Sudoedit(LinuxModule):
    def __init__(self, logger: Logger, executor: Executor, validator: Validator, config: Dict[str, Any], module_name: str, technique_id: int):
        super().__init__(
            logger=logger,
            executor=executor,
            validator=validator,
            config=config,
            module_name=module_name,
            technique_id=technique_id,
            description="Detects potential privilege escalation vectors related to sudoedit configurations."
        )
        self.sudoers_paths = ["/etc/sudoers", "/etc/sudoers.d/"]
        self.sensitive_files = [
            "/etc/passwd", "/etc/shadow", "/etc/sudoers", "/etc/sudoers.d/",
            "/etc/crontab", "/etc/fstab", "/etc/hosts", "/etc/network/interfaces"
        ]

    def check(self) -> bool:
        self.logger.info("Scanning for sudoedit related vulnerabilities...")

        # Check if sudoedit binary exists
        which_sudoedit_command = "which sudoedit"
        which_sudoedit_output = self.executor.run_command(which_sudoedit_command)
        if not which_sudoedit_output.get("stdout"):
            self.logger.info("sudoedit not found on the system. Skipping sudoedit checks.")
            return False

        sudoedit_path = which_sudoedit_output["stdout"].strip()
        self.exploitable_findings.append({
            "type": "Sudoedit Binary Found",
            "description": f"sudoedit binary found at {sudoedit_path}. This tool can be a vector for privilege escalation if misconfigured.",
            "file": sudoedit_path,
            "severity": "Low"
        })

        # Analyze sudoers files for insecure sudoedit configurations
        for sudoers_path in self.sudoers_paths:
            if self.validator.is_safe_path(sudoers_path):
                # If it's a directory, find all files within it
                if self.executor.is_dir(sudoers_path):
                    find_command = f"find {sudoers_path} -type f 2>/dev/null"
                    find_output = self.executor.run_command(find_command)
                    if find_output.get("stdout"):
                        files_to_check = find_output["stdout"].strip().splitlines()
                    else:
                        files_to_check = []
                else:
                    files_to_check = [sudoers_path]

                for file_path in files_to_check:
                    if self.validator.is_safe_path(file_path):
                        # Look for entries allowing sudoedit on sensitive files or with NOPASSWD
                        grep_command = f"grep -E 'sudoedit|NOEDIT' {file_path} 2>/dev/null"
                        grep_output = self.executor.run_command(grep_command)

                        if grep_output.get("stdout"):
                            for line in grep_output["stdout"].strip().splitlines():
                                # Check for NOPASSWD with sudoedit
                                if "NOPASSWD" in line and "sudoedit" in line:
                                    self.exploitable_findings.append({
                                        "type": "Sudoedit with NOPASSWD",
                                        "description": f"Found sudoedit allowed with NOPASSWD in {file_path}: {line}. This can allow a user to edit files as root without a password.",
                                        "file": file_path,
                                        "matched_line": line,
                                        "severity": "Critical"
                                    })
                                # Check for sudoedit on sensitive files
                                for sensitive_file in self.sensitive_files:
                                    if sensitive_file in line and "sudoedit" in line:
                                        self.exploitable_findings.append({
                                            "type": "Sudoedit on Sensitive File",
                                            "description": f"Found sudoedit allowed on sensitive file {sensitive_file} in {file_path}: {line}. This could lead to privilege escalation if abused.",
                                            "file": file_path,
                                            "matched_line": line,
                                            "sensitive_file": sensitive_file,
                                            "severity": "High"
                                        })
                                # Check for sudoedit on ALL files/directories
                                if "sudoedit" in line and "ALL" in line and not any(sf in line for sf in self.sensitive_files):
                                    self.exploitable_findings.append({
                                        "type": "Sudoedit on ALL Files/Directories",
                                        "description": f"Found sudoedit allowed on ALL files/directories in {file_path}: {line}. This is a broad permission that could be abused.",
                                        "file": file_path,
                                        "matched_line": line,
                                        "severity": "Medium"
                                    })
        return len(self.exploitable_findings) > 0

    def analyze(self) -> Dict[str, Any]:
        self.logger.info("Analyzing collected sudoedit findings...")
        if not self.exploitable_findings:
            return {
                "exploitable": False,
                "ai_context": self._generate_ai_context("No sudoedit related vulnerabilities found."),
                "recommendations": []
            }

        analysis_results = {
            "exploitable": True,
            "ai_context": self._generate_ai_context(
                f"Identified {len(self.exploitable_findings)} potentially exploitable sudoedit vulnerabilities. Highest severity: {max([f['severity'] for f in self.exploitable_findings], key=self._severity_to_int) if self.exploitable_findings else 'none'}."
            ),
            "recommendations": self._generate_recommendations(self.exploitable_findings)
        }
        return analysis_results

    def recommend(self) -> Dict[str, Any]:
        if not self.exploitable_findings:
            return self._generate_recommendations([])

        recommendations = []
        for finding in self.exploitable_findings:
            if finding['type'] == "Sudoedit Binary Found":
                recommendations.append(f"Review the sudoedit binary at {finding['file']} and ensure its permissions are correctly configured. Limit its use to authorized users and specific files.")
            elif finding['type'] == "Sudoedit with NOPASSWD":
                recommendations.append(f"Remove NOPASSWD for sudoedit entries in {finding['file']} (matched line: {finding['matched_line']}). Require a password for all sudoedit operations to prevent unauthorized file modifications.")
            elif finding['type'] == "Sudoedit on Sensitive File":
                recommendations.append(f"Restrict sudoedit access to sensitive file {finding['sensitive_file']} in {finding['file']} (matched line: {finding['matched_line']}). Only allow editing of non-sensitive files.")
            elif finding['type'] == "Sudoedit on ALL Files/Directories":
                recommendations.append(f"Restrict sudoedit access from ALL files/directories in {finding['file']} (matched line: {finding['matched_line']}). Define specific files or directories that can be edited.")
        
        return self._generate_recommendations(recommendations)

    def exploit(self) -> Dict[str, Any]:
        """Attempt to exploit identified sudoedit vulnerabilities"""
        self.logger.info("[Sudoedit] Attempting to exploit sudoedit vulnerabilities...")
        exploitation_results = []

        if not self.exploitable_findings:
            self.logger.info("[Sudoedit] No exploitable findings to attempt exploitation.")
            return {'exploited': False, 'details': []}

        for finding in self.exploitable_findings:
            if finding['type'] == "Sudoedit with NOPASSWD":
                self.logger.critical(f"[Sudoedit] Exploiting NOPASSWD sudoedit for file: {finding['file']}")
                # Attempt to edit the file to gain root
                # This is a placeholder. Actual exploitation would depend on the file and context.
                # For example, if it's /etc/shadow, we could add a new root user.
                # If it's a script, we could inject a reverse shell.
                exploitation_results.append({
                    'type': finding['type'],
                    'description': finding['description'],
                    'success': False, # Assume failure for now, as actual exploit is complex
                    'output': "Automated exploitation of sudoedit with NOPASSWD is highly context-dependent and requires specific payload generation. Manual intervention is likely required.",
                    'manual_command': f"sudoedit {finding['file']} and inject malicious content (e.g., add root user to /etc/shadow, inject reverse shell into script)."
                })
            elif finding['type'] == "Sudoedit on Sensitive File" or finding['type'] == "Sudoedit on ALL Files/Directories":
                self.logger.warning(f"[Sudoedit] No automated exploit for '{finding['type']}'. Manual intervention required for file: {finding.get('file', 'N/A')}")
                exploitation_results.append({
                    'type': finding['type'],
                    'description': finding['description'],
                    'success': False,
                    'output': "Automated exploitation is complex and context-dependent. Manual intervention required.",
                    'manual_command': f"Carefully review {finding.get('file', 'N/A')} and attempt to modify it via sudoedit to gain privilege escalation."
                })

        return {'exploited': False, 'details': exploitation_results}