from modules.linux.base import LinuxModule
from utils.logger import Logger
from core.executor import Executor
from core.validator import Validator
from typing import Dict, Any, List

class Capabilities(LinuxModule):
    def __init__(self, logger: Logger, executor: Executor, validator: Validator, config: Dict[str, Any], module_name: str, technique_id: int):
        super().__init__(
            logger=logger,
            executor=executor,
            validator=validator,
            config=config,
            module_name=module_name,
            technique_id=technique_id,
            description="Scan for binaries with dangerous Linux capabilities that can be abused for privilege escalation."
        )
        self.dangerous_capabilities = [
            "cap_chown", "cap_dac_override", "cap_dac_read_search", "cap_fowner",
            "cap_fsetid", "cap_kill", "cap_setgid", "cap_setuid", "cap_setpcap",
            "cap_linux_immutable", "cap_net_bind_service", "cap_net_admin",
            "cap_net_raw", "cap_sys_module", "cap_sys_rawio", "cap_sys_chroot",
            "cap_sys_ptrace", "cap_sys_admin", "cap_sys_boot", "cap_sys_nice",
            "cap_sys_resource", "cap_sys_time", "cap_sys_tty_config", "cap_mknod",
            "cap_lease", "cap_audit_write", "cap_audit_control", "cap_setfcap",
            "cap_mac_override", "cap_mac_admin", "cap_syslog", "cap_wake_alarm",
            "cap_block_suspend", "cap_audit_read"
        ]
        self.findings: List[Dict[str, Any]] = []

    def check(self) -> bool:
        self.logger.info("Checking for dangerous capabilities...")
        command = "getcap -r / 2>/dev/null"
        output = self.executor.run_command(command)

        if output.get("stdout"):
            cap_lines = output["stdout"].strip().splitlines()
            if not cap_lines:
                self.logger.info("No files with capabilities found.")
                return False

            self.logger.info(f"Found {len(cap_lines)} files with capabilities set. Analyzing...")
            for line in cap_lines:
                parts = line.split('=')
                if len(parts) == 2:
                    file_path = parts[0].strip()
                    caps_str = parts[1].strip()

                    for dangerous_cap in self.dangerous_capabilities:
                        if dangerous_cap in caps_str:
                            self.findings.append({
                                "file_path": file_path,
                                "capability": dangerous_cap,
                                "raw_line": line
                            })
                            self.logger.warning(f"Found dangerous capability '{dangerous_cap}' on file: {file_path}")
            return bool(self.findings)
        else:
            self.logger.info("No files with capabilities found or an error occurred during getcap execution.")
            return False

    def analyze(self) -> Dict[str, Any]:
        self.logger.info("Analyzing collected capability findings...")

        if not self.findings:
            return {'exploitable': [], 'ai_context': 'No dangerous capabilities found on the system.'}

        self.exploitable_findings = []
        for finding in self.findings:
            severity = "medium"
            exploit_suggestion = f"Research {finding['capability']} abuse for {finding['file_path']}. Common exploits involve using the capability to bypass file permissions or execute commands as root."
            
            if finding['capability'] in ["cap_setuid", "cap_setgid", "cap_dac_override", "cap_chown", "cap_fowner", "cap_sys_ptrace", "cap_sys_admin"]:
                severity = "high"
                exploit_suggestion = f"The capability '{finding['capability']}' on '{finding['file_path']}' is highly dangerous. It can often be directly abused for root privileges. For example, 'cap_setuid' can allow setting arbitrary UIDs, 'cap_dac_override' bypasses file permissions, and 'cap_sys_admin' grants broad system control. Consult GTFOBins or capability-specific exploit databases for direct exploitation methods."
            
            self.exploitable_findings.append({
                "type": "Linux Capability Abuse",
                "severity": severity,
                "description": f"The file '{finding['file_path']}' has the dangerous capability '{finding['capability']}' set. This can potentially be abused for privilege escalation.",
                "exploit": exploit_suggestion,
                "confidence": "medium" if severity == "medium" else "high"
            })

        ai_context = self._generate_ai_context(self.exploitable_findings)
        
        return {
            'exploitable': self.exploitable_findings,
            'ai_context': ai_context
        }

    def recommend(self) -> Dict[str, Any]:
        if not self.exploitable_findings:
            return {"action": "None", "reason": "No immediately exploitable capabilities found."}

        recommendations = ["To mitigate risks associated with dangerous Linux capabilities:"]
        for finding in self.exploitable_findings:
            recommendations.append(f"- For {finding['file_path']} with capability {finding['capability']}: {finding['exploit']}")
            recommendations.append(f"  - Consider removing the capability from the binary if it's not strictly necessary (e.g., `sudo setcap -r {finding['file_path']}`).")
            recommendations.append(f"  - If the capability is required, ensure the binary is properly secured and its execution context is restricted.")

        return self._generate_recommendations(recommendations)
