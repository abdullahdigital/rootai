from modules.linux.base import Module
from core.executor import Executor
from core.logger import Logger
from core.validator import Validator
from typing import Dict, Any

class LDPreload(Module):
    def __init__(self, logger: Logger, executor: Executor, validator: Validator, config: Dict[str, Any]):
        super().__init__(logger, executor, validator, config, "LDPreload")
        self.description = "Detects misconfigurations related to LD_PRELOAD that can lead to privilege escalation."

    def _check_privilege_escalation(self) -> None:
        self.logger.info("Checking for LD_PRELOAD misconfigurations...")

        # Check for LD_PRELOAD environment variable in /etc/environment or /etc/profile
        self.logger.debug("Checking /etc/environment and /etc/profile for LD_PRELOAD...")
        for env_file in ["/etc/environment", "/etc/profile"]:
            if self.validator.is_safe_path(env_file):
                grep_command = f"grep -E 'LD_PRELOAD' {env_file} 2>/dev/null"
                grep_output = self.executor.execute_command(grep_command)
                if grep_output.get("stdout"):
                    self.results["potential_vectors"].append({
                        "type": "LD_PRELOAD Environment Variable",
                        "description": f"LD_PRELOAD environment variable found in {env_file}. If set globally, this could be abused for privilege escalation.",
                        "file": env_file,
                        "content": grep_output["stdout"].strip(),
                        "severity": "High"
                    })
                    self.logger.warning(f"LD_PRELOAD found in {env_file}.")

        # Check for /etc/ld.so.preload file
        self.logger.debug("Checking for /etc/ld.so.preload file...")
        ld_so_preload_file = "/etc/ld.so.preload"
        if self.validator.is_safe_path(ld_so_preload_file):
            ls_command = f"ls -l {ld_so_preload_file} 2>/dev/null"
            ls_output = self.executor.execute_command(ls_command)
            if ls_output.get("stdout"):
                self.results["potential_vectors"].append({
                    "type": "/etc/ld.so.preload file exists",
                    "description": f"The file {ld_so_preload_file} exists. This file can be used to preload shared libraries globally, which can be abused for privilege escalation if writable by a low-privileged user.",
                    "file": ld_so_preload_file,
                    "severity": "Critical"
                })
                self.logger.critical(f"/etc/ld.so.preload file exists: {ls_output["stdout"].strip()}")

        self.logger.info("LD_PRELOAD misconfiguration check completed.")
