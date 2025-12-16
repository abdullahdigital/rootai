from modules.linux.base import Module
from core.executor import Executor
from utils.logger import Logger
from core.validator import Validator
from typing import Dict, Any

class PAMModules(Module):
    def __init__(self, logger: Logger, executor: Executor, validator: Validator, config: Dict[str, Any]):
        super().__init__(logger, executor, validator, config, "PAMModules")
        self.description = "Detects insecure PAM (Pluggable Authentication Modules) configurations."
        self.pam_config_paths = [
            "/etc/pam.d/*",
            "/etc/pam.conf"
        ]

    def _check_privilege_escalation(self) -> None:
        self.logger.info("Scanning for insecure PAM configurations...")

        for config_path_pattern in self.pam_config_paths:
            if self.validator.is_safe_pattern(config_path_pattern):
                find_command = f"find {config_path_pattern} -type f 2>/dev/null"
                find_output = self.executor.execute_command(find_command)
                if find_output.get("stdout"):
                    config_files = find_output["stdout"].strip().splitlines()
                    for config_file in config_files:
                        if self.validator.is_safe_path(config_file):
                            # Check for insecure permissions on PAM config files
                            permissions_command = f"stat -c '%a %U %G' {config_file}"
                            permissions_output = self.executor.execute_command(permissions_command)
                            if permissions_output.get("stdout"):
                                mode, owner, group = permissions_output["stdout"].strip().split()
                                # Insecure if world-writable or group-writable
                                if int(mode[1]) >= 6 or int(mode[2]) >= 6: # Group or Other writeable
                                    self.results["potential_vectors"].append({
                                        "type": "Insecure PAM Configuration File Permissions",
                                        "description": f"PAM configuration file {config_file} has insecure permissions (mode: {mode}, owner: {owner}, group: {group}). An attacker could modify PAM rules to bypass authentication or gain elevated privileges.",
                                        "file": config_file,
                                        "permissions": mode,
                                        "owner": owner,
                                        "group": group,
                                        "severity": "Critical"
                                    })
                                    self.logger.critical(f"Insecure PAM config file permissions: {config_file}")

                            # Check for specific insecure PAM module configurations (e.g., debug enabled, insecure modules)
                            # This is a heuristic and might require more advanced parsing.
                            grep_insecure_pam = f"grep -E 'debug|prelude|allow_any_user' {config_file} 2>/dev/null"
                            grep_output = self.executor.execute_command(grep_insecure_pam)
                            if grep_output.get("stdout"):
                                self.results["potential_vectors"].append({
                                    "type": "Insecure PAM Module Configuration",
                                    "description": f"PAM configuration file {config_file} contains potentially insecure module options (e.g., debug enabled, insecure modules). This could weaken authentication or provide information to an attacker.",
                                    "file": config_file,
                                    "matches": grep_output["stdout"].strip().splitlines(),
                                    "severity": "High"
                                })
                                self.logger.warning(f"Potentially insecure PAM module config in: {config_file}")

        self.logger.info("PAM configuration scan completed.")
