from modules.linux.base import LinuxModule
from core.executor import Executor
from utils.logger import Logger
from core.validator import Validator
from typing import Dict, Any, List

class DeviceNodes(LinuxModule):
    def __init__(self, logger: Logger, executor: Executor, validator: Validator, config: Dict[str, Any], module_name: str, technique_id: int = 1016):
        super().__init__(
            logger=logger,
            executor=executor,
            validator=validator,
            config=config,
            module_name=module_name,
            technique_id=technique_id,
            description="Detects insecure permissions on device nodes that can lead to privilege escalation."
        )
        self.exploitable_findings: List[Dict[str, Any]] = []
        self.common_device_nodes = [
            "/dev/mem",
            "/dev/kmem",
            "/dev/port",
            "/dev/sda", # Example, should be more generic
            "/dev/sdb",
            "/dev/nvme0n1",
            "/dev/ttyS0",
            "/dev/ttyUSB0"
        ]

    def check(self) -> bool:
        self.logger.info("Checking for insecure device node permissions...")
        self.exploitable_findings = []

        for device_node in self.common_device_nodes:
            if self.validator.is_safe_path(device_node):
                # Check if device node exists
                ls_command = f"ls -l {device_node} 2>/dev/null"
                ls_output = self.executor.run_command(ls_command)
                if ls_output.get("stdout"):
                    # Check permissions of the device node
                    permissions_command = f"stat -c '%a %U %G' {device_node}"
                    permissions_output = self.executor.run_command(permissions_command)
                    if permissions_output.get("stdout"):
                        mode, owner, group = permissions_output["stdout"].strip().split()
                        # Insecure if world-writable or group-writable for sensitive devices
                        if int(mode[1]) >= 6 or int(mode[2]) >= 6: # Group or Other writeable
                            self.exploitable_findings.append({
                                "type": "Insecure Device Node Permissions",
                                "description": f"Device node {device_node} has insecure permissions (mode: {mode}, owner: {owner}, group: {group}). Insecure permissions on device nodes can lead to direct memory access, disk manipulation, or other critical system compromises.",
                                "file": device_node,
                                "permissions": mode,
                                "owner": owner,
                                "group": group,
                                "severity": "Critical"
                            })
                            self.logger.critical(f"Insecure device node permissions: {device_node} (mode: {mode})")

        self.logger.info("Device node permission check completed.")
        return len(self.exploitable_findings) > 0
    def analyze(self) -> Dict[str, Any]:
        self.logger.info("Analyzing collected device node findings...")
        if not self.exploitable_findings:
            return {
                "exploitable": False,
                "ai_context": self._generate_ai_context("No insecure device node permissions found."),
                "recommendations": []
            }

        analysis_results = {
            "exploitable": True,
            "ai_context": self._generate_ai_context(
                f"Identified {len(self.exploitable_findings)} potentially exploitable device node permissions. Highest severity: {max([f['severity'] for f in self.exploitable_findings], key=self._severity_to_int) if self.exploitable_findings else 'none'}."
            ),
            "recommendations": self._generate_recommendations(self.exploitable_findings)
        }
        return analysis_results
    def recommend(self) -> Dict[str, Any]:
        if not self.exploitable_findings:
            return {"action": "None", "reason": "No insecure device node permissions found."}

        return self._generate_recommendations(self.exploitable_findings)

    def _severity_to_int(self, severity: str) -> int:
        return {"low": 0, "medium": 1, "high": 2, "critical": 3}.get(severity.lower(), -1)

    def exploit(self) -> Dict[str, Any]:
        """Attempt to exploit identified insecure device node permissions"""
        self.logger.info("[DeviceNodes] Attempting to exploit insecure device node permissions...")
        exploitation_results = []

        if not self.exploitable_findings:
            self.logger.info("[DeviceNodes] No exploitable findings to attempt exploitation.")
            return {'exploited': False, 'details': []}

        # Placeholder for actual exploitation logic
        # Exploiting device nodes often involves complex techniques
        # like direct memory manipulation or disk access.
        # This would typically involve specific tools or custom compiled exploits.
        for finding in self.exploitable_findings:
            self.logger.warning(f"[DeviceNodes] No automated exploit available for device node {finding['file']}. Manual intervention required.")
            exploitation_results.append({
                'type': finding['type'],
                'file': finding['file'],
                'permissions': finding['permissions'],
                'success': False,
                'output': "No automated exploit available.",
                'manual_command': f"Manually review {finding['file']} and attempt to exploit its insecure permissions (e.g., direct read/write, use specific tools)."
            })

        return {'exploited': False, 'details': exploitation_results}
