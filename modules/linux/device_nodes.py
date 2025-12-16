from modules.linux.base import Module
from core.executor import Executor
from utils.logger import Logger
from core.validator import Validator
from typing import Dict, Any

class DeviceNodes(Module):
    def __init__(self, logger: Logger, executor: Executor, validator: Validator, config: Dict[str, Any]):
        super().__init__(logger, executor, validator, config, "DeviceNodes")
        self.description = "Detects insecure permissions on device nodes that can lead to privilege escalation."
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

    def _check_privilege_escalation(self) -> None:
        self.logger.info("Checking for insecure device node permissions...")

        for device_node in self.common_device_nodes:
            if self.validator.is_safe_path(device_node):
                # Check if device node exists
                ls_command = f"ls -l {device_node} 2>/dev/null"
                ls_output = self.executor.execute_command(ls_command)
                if ls_output.get("stdout"):
                    # Check permissions of the device node
                    permissions_command = f"stat -c '%a %U %G' {device_node}"
                    permissions_output = self.executor.execute_command(permissions_command)
                    if permissions_output.get("stdout"):
                        mode, owner, group = permissions_output["stdout"].strip().split()
                        # Insecure if world-writable or group-writable for sensitive devices
                        if int(mode[1]) >= 6 or int(mode[2]) >= 6: # Group or Other writeable
                            self.results["potential_vectors"].append({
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
