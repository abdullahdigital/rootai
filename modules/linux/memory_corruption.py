from modules.linux.base import LinuxModule
from core.executor import Executor
from utils.logger import Logger
from core.validator import Validator
from typing import Dict, Any, List

class MemoryCorruption(LinuxModule):
    def __init__(self, logger: Logger, executor: Executor, validator: Validator, config: Dict[str, Any], module_name: str, technique_id: int = 1009):
        super().__init__(
            logger=logger,
            executor=executor,
            validator=validator,
            config=config,
            module_name=module_name,
            technique_id=technique_id,
            description="Identifies potential memory corruption vulnerabilities (e.g., stack overflows, heap overflows) in running processes."
        )
        self.exploitable_findings: List[Dict[str, Any]] = []

    def check(self) -> bool:
        self.logger.info("Scanning for potential memory corruption vulnerabilities...")

        # This module is inherently difficult to implement with simple shell commands.
        # Memory corruption vulnerabilities typically require dynamic analysis, fuzzing, or static code analysis.
        # For the purpose of this framework, we will focus on identifying processes that might be susceptible
        # due to their nature (e.g., network services, SUID binaries) and recommend further investigation.

        self.exploitable_findings = []

        # Identify processes running as root or with elevated privileges
        self.logger.debug("Identifying processes running as root or with elevated privileges...")
        ps_command = "ps aux | awk '$1 == \"root\" || $1 == \"0\" {print $2, $11}' 2>/dev/null"
        ps_output = self.executor.run_command(ps_command)

        if ps_output.get("stdout"):
            privileged_processes = ps_output["stdout"].strip().splitlines()
            for process_info in privileged_processes:
                parts = process_info.split(' ', 1)
                if len(parts) == 2:
                    pid, cmd = parts
                    finding = {
                        "type": "Privileged Process - Potential Memory Corruption Target",
                        "description": f"Process (PID: {pid}, Cmd: '{cmd}') is running with elevated privileges. Such processes are prime targets for memory corruption exploits if vulnerabilities exist. Manual analysis, fuzzing, or dedicated vulnerability scanning is recommended.",
                        "pid": pid,
                        "cmdline": cmd,
                        "severity": "Medium"
                    }
                    self.exploitable_findings.append(finding)
                    self.logger.warning(f"Privileged process identified as potential memory corruption target: {cmd}")

        # Identify network-facing services that might be vulnerable
        self.logger.debug("Identifying network-facing services...")
        netstat_command = "netstat -tulnp | grep -E 'LISTEN' | awk '{print $7, $NF}' 2>/dev/null"
        netstat_output = self.executor.run_command(netstat_command)

        if netstat_output.get("stdout"):
            network_services = netstat_output["stdout"].strip().splitlines()
            for service_info in network_services:
                parts = service_info.split('/', 1)
                if len(parts) == 2:
                    pid_name, address = parts
                    pid = pid_name.split(' ')[0]
                    name = pid_name.split(' ')[1]
                    finding = {
                        "type": "Network Service - Potential Memory Corruption Target",
                        "description": f"Network service '{name}' (PID: {pid}) listening on {address}. Network-facing services are often targeted for memory corruption exploits. Manual analysis, fuzzing, or dedicated vulnerability scanning is recommended.",
                        "pid": pid,
                        "name": name,
                        "address": address,
                        "severity": "Medium"
                    }
                    self.exploitable_findings.append(finding)
                    self.logger.warning(f"Network service identified as potential memory corruption target: {name}")

        self.logger.info("Memory corruption vulnerability scan completed (heuristic).")
        return len(self.exploitable_findings) > 0

    def analyze(self) -> Dict[str, Any]:
        self.logger.info("Analyzing collected memory corruption findings...")
        if not self.exploitable_findings:
            return {
                "exploitable": False,
                "ai_context": self._generate_ai_context("No potential memory corruption targets found."),
                "recommendations": []
            }

        analysis_results = {
            "exploitable": True,
            "ai_context": self._generate_ai_context(
                f"Identified {len(self.exploitable_findings)} potential memory corruption targets. "
                f"Highest severity: {max([f['severity'] for f in self.exploitable_findings], key=self._severity_to_int) if self.exploitable_findings else 'none'}."
            ),
            "recommendations": self._generate_recommendations(self.exploitable_findings)
        }
        return analysis_results

    def recommend(self) -> Dict[str, Any]:
        if not self.exploitable_findings:
            return {"action": "None", "reason": "No potential memory corruption targets found."}
        
        return self._generate_recommendations(self.exploitable_findings)

    def _severity_to_int(self, severity: str) -> int:
        return {"low": 0, "medium": 1, "high": 2, "critical": 3}.get(severity.lower(), -1)
