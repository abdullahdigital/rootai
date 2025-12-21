from modules.linux.base import LinuxModule
from core.executor import Executor
from core.validator import Validator
from utils.logger import Logger

from typing import Dict, Any, List

class WeakCredentials(LinuxModule):
    def __init__(self, logger: Logger, executor: Executor, validator: Validator, config: Dict[str, Any], module_name: str, technique_id: int):
        super().__init__(
            logger=logger,
            executor=executor,
            validator=validator,
            config=config,
            module_name=module_name,
            technique_id=technique_id,
            description="Detects weak or default credentials in common configuration files and services."
        )
        self.exploitable_findings: List[Dict[str, Any]] = []

        self.credential_paths = [
            "/etc/passwd", "/etc/shadow", "/etc/ssh/sshd_config",
            "/etc/vsftpd.conf", "/etc/proftpd/proftpd.conf",
            "/etc/mysql/my.cnf", "/etc/postgresql/",
            "/var/www/html/config.php", "/var/www/html/wp-config.php",
            "/opt/", "/srv/", "/home/", "/root/"
        ]
        self.weak_credential_patterns = [
            "password=\s*\S+", "pass=\s*\S+", "user=\s*root", "user=\s*admin",
            "PermitEmptyPasswords\s+yes", "PasswordAuthentication\s+yes",
            "default", "admin", "toor", "123456", "password", "test"
        ]

    def check(self) -> bool:
        self.logger.info("Scanning for weak or default credentials...")

        for path in self.credential_paths:
            if self.validator.is_safe_path(path):
                # If it's a directory, find all files within it
                if self.executor.is_dir(path):
                    find_command = f"find {path} -type f -print 2>/dev/null"
                    find_output = self.executor.run_command(find_command)
                    if find_output.get("stdout"):
                        files_to_check = find_output["stdout"].strip().splitlines()
                    else:
                        files_to_check = []
                else:
                    files_to_check = [path]

                for file_path in files_to_check:
                    if self.validator.is_safe_path(file_path):
                        # Check permissions of sensitive files like /etc/shadow
                        if file_path == "/etc/shadow":
                            permissions_command = f"stat -c '%a' {file_path}"
                            permissions_output = self.executor.run_command(permissions_command)
                            if permissions_output.get("stdout"):
                                mode = permissions_output["stdout"].strip()
                                if int(mode, 8) & 0o007 != 0: # Check if world-readable/writable
                                    self.exploitable_findings.append({
                                        "type": "Insecure /etc/shadow Permissions",
                                        "description": f"/etc/shadow has insecure permissions ({mode}). It should not be world-readable.",
                                        "file": file_path,
                                        "permissions": mode,
                                        "severity": "Critical"
                                    })

                        # Grep for weak credential patterns
                        for pattern in self.weak_credential_patterns:
                            grep_command = f"grep -i -E '{pattern}' {file_path} 2>/dev/null"
                            grep_output = self.executor.run_command(grep_command, shell=True)

                            if grep_output.get("stdout"):
                                self.exploitable_findings.append({
                                    "type": "Weak/Default Credential Found",
                                    "description": f"Potentially weak or default credential found in {file_path}. Matched pattern: {pattern}.",
                                    "file": file_path,
                                    "matches": grep_output["stdout"].strip().splitlines(),
                                    "severity": "High"
                                 })
        return len(self.exploitable_findings) > 0

    def analyze(self) -> Dict[str, Any]:
        self.logger.info("Analyzing collected weak credential findings...")
        if not self.exploitable_findings:
            return {
                "exploitable": False,
                "ai_context": self._generate_ai_context("No weak or default credentials found."),
                "recommendations": []
            }

        analysis_results = {
            "exploitable": True,
            "ai_context": self._generate_ai_context(
                f"Identified {len(self.exploitable_findings)} potentially exploitable weak credential issues. "
                f"Highest severity: {max([f['severity'] for f in self.exploitable_findings], key=self._severity_to_int) if self.exploitable_findings else 'none'}."
            ),
            "recommendations": self._generate_recommendations(self.exploitable_findings)
        }
        return analysis_results

    def recommend(self) -> Dict[str, Any]:
        if not self.exploitable_findings:
            return {"action": "None", "reason": "No weak or default credentials found."}
        
        return self._generate_recommendations(self.exploitable_findings)

    def _severity_to_int(self, severity: str) -> int:
        return {"low": 0, "medium": 1, "high": 2, "critical": 3}.get(severity.lower(), -1)

    def exploit(self) -> Dict[str, Any]:
        self.logger.info("Attempting to exploit weak credentials...")
        if not self.exploitable_findings:
            return {"success": False, "message": "No exploitable weak credentials found."}

        # Placeholder for actual exploitation logic
        # In a real scenario, this would involve attempting to log in with found credentials
        # or using them in other services.
        first_finding = self.exploitable_findings[0]
        self.logger.info(f"Attempting to use first weak credential finding: {first_finding['description']}")

        # Simulate an exploit attempt
        # For example, if it's an insecure /etc/shadow, we might try to read it
        # If it's a weak password in a config file, we might try to use it for SSH/FTP etc.
        
        # For now, we'll just report on the finding and suggest manual steps.
        return {
            "success": False,
            "message": f"Manual exploitation required for: {first_finding['description']}. Consider using tools like hydra or trying to log in directly.",
            "finding": first_finding
        }
