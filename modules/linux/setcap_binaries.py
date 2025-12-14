from modules.linux.base import LinuxModule
from utils.logger import Logger
from core.executor import Executor
from core.validator import Validator
from typing import Dict, Any, List

class SetcapBinaries(LinuxModule):
    def __init__(self, logger: Logger, executor: Executor, validator: Validator, config: Dict[str, Any]):
        super().__init__(
            logger=logger,
            executor=executor,
            validator=validator,
            config=config,
            module_name="SetcapBinaries",
            technique_id=9, # Continuing from technique_id 8 for nfs_misconfig.py
            description="Scan for binaries with Linux capabilities set that can be abused for privilege escalation."
        )
        self.findings: List[Dict[str, Any]] = []

    def check(self) -> bool:
        self.logger.info("Checking for binaries with capabilities...")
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
                    self._log_finding(
                        file_path=file_path,
                        capabilities=caps_str,
                        raw_line=line
                    )
            return bool(self.findings)
        else:
            self.logger.info("No files with capabilities found or an error occurred during getcap execution.")
            return False

    def analyze(self) -> Dict[str, Any]:
        self.logger.info("Analyzing collected setcap binary findings...")
        analysis_results = {
            "exploitable": False,
            "ai_context": "",
            "recommendations": []
        }

        if not self.findings:
            analysis_results["ai_context"] = self._generate_ai_context(
                f"No binaries with capabilities found on the system."
            )
            return analysis_results

        exploitable_found = False
        for finding in self.findings:
            severity = "medium"
            exploit_suggestion = f"Research how to abuse the capabilities '{finding['capabilities']}' on binary '{finding['file_path']}'. Common exploits involve using specific capabilities (e.g., cap_setuid, cap_net_raw) to bypass security restrictions or execute commands as root. Consult GTFOBins or capability-specific exploit databases."
            
            # Heuristic for high severity capabilities - these are often directly exploitable
            if any(cap in finding['capabilities'] for cap in ["cap_setuid", "cap_setgid", "cap_dac_override", "cap_chown", "cap_fowner", "cap_sys_ptrace", "cap_sys_admin", "cap_net_raw"]):
                severity = "high"
                exploitable_found = True
                exploit_suggestion = f"The binary '{finding['file_path']}' has highly dangerous capabilities '{finding['capabilities']}'. These can often be directly abused for root privileges. For example, 'cap_setuid' can allow setting arbitrary UIDs, 'cap_dac_override' bypasses file permissions, and 'cap_sys_admin' grants broad system control. Consult GTFOBins or capability-specific exploit databases for direct exploitation methods."
            
            self.exploitable_findings.append({
                "type": "Setcap Binary Abuse",
                "severity": severity,
                "description": f"The binary '{finding['file_path']}' has capabilities '{finding['capabilities']}' set. This can potentially be abused for privilege escalation.",
                "exploit": exploit_suggestion,
                "confidence": "medium" if severity == "medium" else "high"
            })

        analysis_results["exploitable"] = exploitable_found
        analysis_results["ai_context"] = self._generate_ai_context(
            f"Identified {len(self.exploitable_findings)} binaries with potentially exploitable capabilities. "
            f"Highest severity: {max([f['severity'] for f in self.exploitable_findings], key=self._severity_to_int) if self.exploitable_findings else 'none'}."
        )
        analysis_results["recommendations"] = self._generate_recommendations(self.exploitable_findings)
        return analysis_results

    def recommend(self) -> Dict[str, Any]:
        if not self.exploitable_findings:
            return {'action': 'monitor', 'reason': 'No immediately exploitable setcap binaries found.'}

        # Prioritize high severity findings
        high_findings = [f for f in self.exploitable_findings if f['severity'] == 'high']

        if high_findings:
            target_finding = high_findings[0]
            return {
                'action': 'exploit',
                'target': f"Binary {target_finding['file_path']} with {target_finding['capabilities']}",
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
                    'target': f"Binary {target_finding['file_path']} with {target_finding['capabilities']}",
                    'technique': target_finding['exploit'],
                    'confidence': 'medium',
                    'safe_mode_allowed': True # Investigation is safe
                }

        return {'action': 'monitor', 'reason': 'Low severity setcap binary findings only.'}

    def _log_finding(self, file_path: str, capabilities: str, raw_line: str) -> None:
        self.logger.warning(f"Found binary '{file_path}' with capabilities: {capabilities}")
        self.findings.append({
            "file_path": file_path,
            "capabilities": capabilities,
            "raw_line": raw_line
        })

    def _severity_to_int(self, severity: str) -> int:
        return {"low": 0, "medium": 1, "high": 2, "critical": 3}.get(severity.lower(), -1)
