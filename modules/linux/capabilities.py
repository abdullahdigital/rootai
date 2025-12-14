from modules.linux.base import LinuxModule
from utils.logger import Logger
from core.executor import Executor
from core.validator import Validator
from typing import Dict, Any, List

class Capabilities(LinuxModule):
    def __init__(self, logger: Logger, executor: Executor, validator: Validator, config: Dict[str, Any]):
        super().__init__(
            logger=logger,
            executor=executor,
            validator=validator,
            config=config,
            module_name="Capabilities",
            technique_id=7, # Continuing from technique_id 6 for kernel_exploits.py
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
        output = self.executor.execute_safe_command(command)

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
        analysis_results = {
            "exploitable": False,
            "ai_context": "",
            "recommendations": []
        }

        if not self.findings:
            analysis_results["ai_context"] = self._generate_ai_context(
                f"No dangerous capabilities found on the system."
            )
            return analysis_results

        exploitable_found = False
        self.exploitable_findings = [] # Initialize or clear for each analysis run
        for finding in self.findings:
            severity = "medium"
            exploit_suggestion = f"Research {finding['capability']} abuse for {finding['file_path']}. Common exploits involve using the capability to bypass file permissions or execute commands as root."
            
            if finding['capability'] in ["cap_setuid", "cap_setgid", "cap_dac_override", "cap_chown", "cap_fowner", "cap_sys_ptrace", "cap_sys_admin"]:
                severity = "high"
                exploitable_found = True
                exploit_suggestion = f"The capability '{finding['capability']}' on '{finding['file_path']}' is highly dangerous. It can often be directly abused for root privileges. For example, 'cap_setuid' can allow setting arbitrary UIDs, 'cap_dac_override' bypasses file permissions, and 'cap_sys_admin' grants broad system control. Consult GTFOBins or capability-specific exploit databases for direct exploitation methods."
            
            self.exploitable_findings.append({
                "type": "Linux Capability Abuse",
                "severity": severity,
                "description": f"The file '{finding['file_path']}' has the dangerous capability '{finding['capability']}' set. This can potentially be abused for privilege escalation.",
                "exploit": exploit_suggestion,
                "confidence": "medium" if severity == "medium" else "high"
            })

        analysis_results["exploitable"] = exploitable_found
        analysis_results["ai_context"] = self._generate_ai_context(
            f"Identified {len(self.exploitable_findings)} potentially exploitable capabilities. "
            f"Highest severity: {max([f['severity'] for f in self.exploitable_findings], key=self._severity_to_int) if self.exploitable_findings else 'none'}."
        )
        analysis_results["recommendations"] = self._generate_recommendations(self.exploitable_findings)
        return analysis_results

    def recommend(self) -> Dict[str, Any]:
        if not self.exploitable_findings:
            return {'action': 'monitor', 'reason': 'No immediately exploitable capabilities found.'}

        # Prioritize high severity findings
        high_findings = [f for f in self.exploitable_findings if f['severity'] == 'high']

        if high_findings:
            target_finding = high_findings[0]
            return {
                'action': 'exploit',
                'target': f"Binary {target_finding['file_path']} with {target_finding['capability']}",
                'technique': target_finding['exploit'],
                'confidence': 'high',
                'safe_mode_allowed': False # Exploiting capabilities can be destructive
            }
        else:
            # If no high, but medium exist
            medium_findings = [f for f in self.exploitable_findings if f['severity'] == 'medium']
            if medium_findings:
                target_finding = medium_findings[0]
                return {
                    'action': 'investigate',
                    'target': f"Binary {target_finding['file_path']} with {target_finding['capability']}",
                    'technique': target_finding['exploit'],
                    'confidence': 'medium',
                    'safe_mode_allowed': True # Investigation is safe
                }

        return {'action': 'monitor', 'reason': 'Low severity capability findings only.'}


    def _severity_to_int(self, severity: str) -> int:
        return {"low": 0, "medium": 1, "high": 2, "critical": 3}.get(severity.lower(), -1)
