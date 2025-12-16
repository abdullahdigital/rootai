from modules.linux.base import Module
from core.executor import Executor
from utils.logger import Logger
from core.validator import Validator
from typing import Dict, Any

class TTYPTY(Module):
    def __init__(self, logger: Logger, executor: Executor, validator: Validator, config: Dict[str, Any]):
        super().__init__(logger, executor, validator, config, "TTYPTY")
        self.description = "Detects misconfigurations related to TTY/PTY devices that can lead to privilege escalation."

    def _check_privilege_escalation(self) -> None:
        self.logger.info("Checking for TTY/PTY misconfigurations...")

        # Check for insecure permissions on /dev/pts
        self.logger.debug("Checking permissions on /dev/pts...")
        dev_pts_path = "/dev/pts"
        if self.validator.is_safe_path(dev_pts_path):
            permissions_command = f"stat -c '%a' {dev_pts_path}"
            permissions_output = self.executor.execute_command(permissions_command)
            if permissions_output.get("stdout"):
                mode = permissions_output["stdout"].strip()
                # Typically, /dev/pts should be 0600 or 0620. World-writable is insecure.
                if int(mode[2]) >= 2: # Other writable
                    self.results["potential_vectors"].append({
                        "type": "Insecure /dev/pts Permissions",
                        "description": f"The /dev/pts directory has insecure permissions (mode: {mode}). World-writable /dev/pts can lead to TTY hijacking or other attacks.",
                        "file": dev_pts_path,
                        "permissions": mode,
                        "severity": "Critical"
                    })
                    self.logger.critical(f"Insecure /dev/pts permissions: {dev_pts_path} (mode: {mode})")

        # Check for insecure permissions on /dev/tty
        self.logger.debug("Checking permissions on /dev/tty...")
        dev_tty_path = "/dev/tty"
        if self.validator.is_safe_path(dev_tty_path):
            permissions_command = f"stat -c '%a' {dev_tty_path}"
            permissions_output = self.executor.execute_command(permissions_command)
            if permissions_output.get("stdout"):
                mode = permissions_output["stdout"].strip()
                # Typically, /dev/tty should be 0666. World-writable is insecure.
                if int(mode[2]) >= 2: # Other writable
                    self.results["potential_vectors"].append({
                        "type": "Insecure /dev/tty Permissions",
                        "description": f"The /dev/tty device has insecure permissions (mode: {mode}). World-writable /dev/tty can lead to TTY hijacking or other attacks.",
                        "file": dev_tty_path,
                        "permissions": mode,
                        "severity": "Critical"
                    })
                    self.logger.critical(f"Insecure /dev/tty permissions: {dev_tty_path} (mode: {mode})")

        self.logger.info("TTY/PTY misconfiguration check completed.")
