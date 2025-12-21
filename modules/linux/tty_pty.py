from modules.linux.base import LinuxModule
from core.executor import Executor
from utils.logger import Logger
from core.validator import Validator
from typing import Dict, Any, List

class TTYPTY(LinuxModule):
    def __init__(self, logger: Logger, executor: Executor, validator: Validator, config: Dict[str, Any], module_name: str, technique_id: int = 1011):
        super().__init__(
            logger=logger,
            executor=executor,
            validator=validator,
            config=config,
            module_name=module_name,
            technique_id=technique_id,
            description="Detects misconfigurations related to TTY/PTY devices that can lead to privilege escalation."
        )
        self.exploitable_findings: List[Dict[str, Any]] = []

    def check(self) -> bool:
        self.logger.info("Checking for TTY/PTY misconfigurations...")

        # Check for insecure permissions on /dev/pts
        self.logger.debug("Checking permissions on /dev/pts...")
        dev_pts_path = "/dev/pts"
        if self.validator.validate_path(dev_pts_path):
            permissions_command = f"stat -c '%a' {dev_pts_path}"
            permissions_output = self.executor.run_command(permissions_command)
            if permissions_output.get("stdout"):
                mode = permissions_output["stdout"].strip()
                # Typically, /dev/pts should be 0600 or 0620. World-writable is insecure.
                if int(mode[2]) >= 2: # Other writable
                    self.exploitable_findings.append({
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
        if self.validator.validate_path(dev_tty_path):
            permissions_command = f"stat -c '%a' {dev_tty_path}"
            permissions_output = self.executor.run_command(permissions_command, shell=True)
            if permissions_output.get("stdout"):
                mode = permissions_output["stdout"].strip()
                # Typically, /dev/tty should be 0666. World-writable is insecure.
                if int(mode[2]) >= 2: # Other writable
                    self.exploitable_findings.append({
                        "type": "Insecure /dev/tty Permissions",
                        "description": f"The /dev/tty device has insecure permissions (mode: {mode}). World-writable /dev/tty can lead to TTY hijacking or other attacks.",
                        "file": dev_tty_path,
                        "permissions": mode,
                        "severity": "Critical"
                    })
                    self.logger.critical(f"Insecure /dev/tty permissions: {dev_tty_path} (mode: {mode})")
        return len(self.exploitable_findings) > 0

    def analyze(self) -> Dict[str, Any]:
        self.logger.info("Analyzing collected TTY/PTY findings...")
        if not self.exploitable_findings:
            return {
                "exploitable": False,
                "ai_context": self._generate_ai_context("No TTY/PTY misconfigurations found."),
                "recommendations": []
            }

        analysis_results = {
            "exploitable": True,
            "ai_context": self._generate_ai_context(
                f"Identified {len(self.exploitable_findings)} potentially exploitable TTY/PTY misconfigurations. "
                f"Highest severity: {max([f['severity'] for f in self.exploitable_findings], key=self._severity_to_int) if self.exploitable_findings else 'none'}."
            ),
            "recommendations": self._generate_recommendations(self.exploitable_findings)
        }
        return analysis_results

    def recommend(self) -> Dict[str, Any]:
        if not self.exploitable_findings:
            return {"action": "None", "reason": "No TTY/PTY misconfigurations found."}
        
        return self._generate_recommendations(self.exploitable_findings)

    def _severity_to_int(self, severity: str) -> int:
        return {"low": 0, "medium": 1, "high": 2, "critical": 3}.get(severity.lower(), -1)
