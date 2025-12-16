from modules.linux.base import Module
from core.executor import Executor
from utils.logger import Logger
from core.validator import Validator
from typing import Dict, Any

class FileDescriptors(Module):
    def __init__(self, logger: Logger, executor: Executor, validator: Validator, config: Dict[str, Any]):
        super().__init__(logger, executor, validator, config, "FileDescriptors")
        self.description = "Detects processes with interesting open file descriptors that could lead to privilege escalation."

    def _check_privilege_escalation(self) -> None:
        self.logger.info("Scanning for interesting open file descriptors...")

        # Find processes with open file descriptors to sensitive files or devices
        # This is a complex area, so we'll focus on a few common scenarios.

        # Scenario 1: Processes with open FDs to /etc/shadow or /etc/sudoers
        self.logger.debug("Checking for processes with FDs to /etc/shadow or /etc/sudoers...")
        for sensitive_file in ["/etc/shadow", "/etc/sudoers"]:
            lsof_command = f"lsof -Fpfn 2>/dev/null | awk '/^p/{{pid=$0}}/^{sensitive_file}/{{print pid, $0}}'"
            lsof_output = self.executor.execute_command(lsof_command)
            if lsof_output.get("stdout"):
                for line in lsof_output["stdout"].strip().splitlines():
                    parts = line.split(' ')
                    if len(parts) >= 2:
                        pid_line = parts[0]
                        file_line = parts[1]
                        pid = pid_line[1:] # Remove 'p'
                        file_path = file_line[1:] # Remove 'f'

                        # Get process command line for context
                        cmdline_command = f"cat /proc/{pid}/cmdline 2>/dev/null"
                        cmdline_output = self.executor.execute_command(cmdline_command)
                        cmdline = cmdline_output.get("stdout", "").replace('\0', ' ').strip()

                        self.results["potential_vectors"].append({
                            "type": "Sensitive File Descriptor Exposure",
                            "description": f"Process (PID: {pid}, Cmd: '{cmdline}') has an open file descriptor to sensitive file: {file_path}. This could indicate a process handling sensitive data or a potential information leak.",
                            "pid": pid,
                            "file": file_path,
                            "cmdline": cmdline,
                            "severity": "High"
                        })
                        self.logger.warning(f"Process {pid} has FD to {file_path}")

        # Scenario 2: Processes with open FDs to /dev/mem or /dev/kmem
        self.logger.debug("Checking for processes with FDs to /dev/mem or /dev/kmem...")
        for device_file in ["/dev/mem", "/dev/kmem"]:
            lsof_command = f"lsof -Fpfn 2>/dev/null | awk '/^p/{{pid=$0}}/^{device_file}/{{print pid, $0}}'"
            lsof_output = self.executor.execute_command(lsof_command)
            if lsof_output.get("stdout"):
                for line in lsof_output["stdout"].strip().splitlines():
                    parts = line.split(' ')
                    if len(parts) >= 2:
                        pid_line = parts[0]
                        file_line = parts[1]
                        pid = pid_line[1:] # Remove 'p'
                        file_path = file_line[1:] # Remove 'f'

                        cmdline_command = f"cat /proc/{pid}/cmdline 2>/dev/null"
                        cmdline_output = self.executor.execute_command(cmdline_command)
                        cmdline = cmdline_output.get("stdout", "").replace('\0', ' ').strip()

                        self.results["potential_vectors"].append({
                            "type": "Kernel Memory Access via FD",
                            "description": f"Process (PID: {pid}, Cmd: '{cmdline}') has an open file descriptor to kernel memory device: {file_path}. This is highly critical and could allow direct manipulation of kernel memory.",
                            "pid": pid,
                            "file": file_path,
                            "cmdline": cmdline,
                            "severity": "Critical"
                        })
                        self.logger.critical(f"Process {pid} has FD to {file_path}")

        self.logger.info("File descriptor scan completed.")
