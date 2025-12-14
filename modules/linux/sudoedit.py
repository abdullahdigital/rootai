from modules.linux.base import Module
from modules.linux.logger import Logger
from modules.linux.executor import Executor
from modules.linux.validator import Validator
from typing import Dict, Any

class Sudoedit(Module):
    def __init__(self, logger: Logger, executor: Executor, validator: Validator, config: Dict[str, Any]):
        super().__init__(logger, executor, validator, config, "Sudoedit")
        self.description = "Detects potential privilege escalation vectors related to sudoedit configurations."
        self.sudoers_paths = ["/etc/sudoers", "/etc/sudoers.d/"]
        self.sensitive_files = [
            "/etc/passwd", "/etc/shadow", "/etc/sudoers", "/etc/sudoers.d/",
            "/etc/crontab", "/etc/fstab", "/etc/hosts", "/etc/network/interfaces"
        ]

    def _check_privilege_escalation(self) -> None:
        self.logger.info("Scanning for sudoedit related vulnerabilities...")

        # Check if sudoedit binary exists
        which_sudoedit_command = "which sudoedit"
        which_sudoedit_output = self.executor.execute_command(which_sudoedit_command)
        if not which_sudoedit_output.get("stdout"):
            self.logger.info("sudoedit not found on the system. Skipping sudoedit checks.")
            return

        sudoedit_path = which_sudoedit_output["stdout"].strip()
        self.results["potential_vectors"].append({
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
                    find_output = self.executor.execute_command(find_command)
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
                        grep_output = self.executor.execute_command(grep_command)

                        if grep_output.get("stdout"):
                            for line in grep_output["stdout"].strip().splitlines():
                                # Check for NOPASSWD with sudoedit
                                if "NOPASSWD" in line and "sudoedit" in line:
                                    self.results["potential_vectors"].append({
                                        "type": "Sudoedit with NOPASSWD",
                                        "description": f"Found sudoedit allowed with NOPASSWD in {file_path}: {line}. This can allow a user to edit files as root without a password.",
                                        "file": file_path,
                                        "matched_line": line,
                                        "severity": "Critical"
                                    })
                                # Check for sudoedit on sensitive files
                                for sensitive_file in self.sensitive_files:
                                    if sensitive_file in line and "sudoedit" in line:
                                        self.results["potential_vectors"].append({
                                            "type": "Sudoedit on Sensitive File",
                                            "description": f"Found sudoedit allowed on sensitive file {sensitive_file} in {file_path}: {line}. This could lead to privilege escalation if abused.",
                                            "file": file_path,
                                            "matched_line": line,
                                            "sensitive_file": sensitive_file,
                                            "severity": "High"
                                        })
                                # Check for sudoedit on ALL files/directories
                                if "sudoedit" in line and "ALL" in line and not any(sf in line for sf in self.sensitive_files):
                                    self.results["potential_vectors"].append({
                                        "type": "Sudoedit on ALL Files/Directories",
                                        "description": f"Found sudoedit allowed on ALL files/directories in {file_path}: {line}. This is a broad permission that could be abused.",
                                        "file": file_path,
                                        "matched_line": line,
                                        "severity": "Medium"
                                    })
