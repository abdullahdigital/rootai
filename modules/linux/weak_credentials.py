from modules.linux.base import Module
from modules.linux.logger import Logger
from modules.linux.executor import Executor
from modules.linux.validator import Validator
from typing import Dict, Any

class WeakCredentials(Module):
    def __init__(self, logger: Logger, executor: Executor, validator: Validator, config: Dict[str, Any]):
        super().__init__(logger, executor, validator, config, "WeakCredentials")
        self.description = "Detects weak or default credentials in common configuration files and services."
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

    def _check_privilege_escalation(self) -> None:
        self.logger.info("Scanning for weak or default credentials...")

        for path in self.credential_paths:
            if self.validator.is_safe_path(path):
                # If it's a directory, find all files within it
                if self.executor.is_dir(path):
                    find_command = f"find {path} -type f -print 2>/dev/null"
                    find_output = self.executor.execute_command(find_command)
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
                            permissions_output = self.executor.execute_command(permissions_command)
                            if permissions_output.get("stdout"):
                                mode = permissions_output["stdout"].strip()
                                if int(mode, 8) & 0o007 != 0: # Check if world-readable/writable
                                    self.results["potential_vectors"].append({
                                        "type": "Insecure /etc/shadow Permissions",
                                        "description": f"/etc/shadow has insecure permissions ({mode}). It should not be world-readable.",
                                        "file": file_path,
                                        "permissions": mode,
                                        "severity": "Critical"
                                    })

                        # Grep for weak credential patterns
                        for pattern in self.weak_credential_patterns:
                            grep_command = f"grep -i -E '{pattern}' {file_path} 2>/dev/null"
                            grep_output = self.executor.execute_command(grep_command)

                            if grep_output.get("stdout"):
                                self.results["potential_vectors"].append({
                                    "type": "Weak/Default Credential Found",
                                    "description": f"Potentially weak or default credential found in {file_path}. Matched pattern: {pattern}.",
                                    "file": file_path,
                                    "matches": grep_output["stdout"].strip().splitlines(),
                                    "severity": "High"
                                })
