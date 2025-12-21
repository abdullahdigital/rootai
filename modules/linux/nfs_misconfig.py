from modules.linux.base import LinuxModule
from utils.logger import Logger
from core.executor import Executor
from core.validator import Validator
from typing import Dict, Any, List
import os

class NFSMisconfig(LinuxModule):
    def __init__(self, logger: Logger, executor: Executor, validator: Validator, config: Dict[str, Any], module_name: str, technique_id: int):
        super().__init__(
            logger=logger,
            executor=executor,
            validator=validator,
            config=config,
            module_name=module_name,
            technique_id=technique_id, # Continuing from technique_id 7 for capabilities.py
            description="Scan for NFS misconfigurations like no_root_squash that can lead to privilege escalation."
        )
        self.exports_file = "/etc/exports"
        self.findings: List[Dict[str, Any]] = []

    def check(self) -> bool:
        self.logger.info("Checking for NFS misconfigurations...")
        if not os.path.exists(self.exports_file):
            self.logger.info(f"NFS exports file not found at {self.exports_file}.")
            return False

        command = f"cat {self.exports_file}"
        output = self.executor.run_command(command)

        if output.get("stdout"):
            exports_content = output["stdout"].strip()
            if not exports_content:
                self.logger.info(f"NFS exports file {self.exports_file} is empty.")
                return False

            self.logger.info(f"Analyzing {self.exports_file} for misconfigurations...")

            for line in exports_content.splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue

                if "no_root_squash" in line:
                    self._log_finding(
                        export_line=line,
                        misconfig_type="no_root_squash",
                        severity="critical"
                    )
                elif "rw" in line and "no_root_squash" not in line and "all_squash" not in line:
                    self._log_finding(
                        export_line=line,
                        misconfig_type="potentially_insecure_rw",
                        severity="medium"
                    )
            return bool(self.findings)
        else:
            self.logger.info(f"No content in {self.exports_file} or an error occurred during cat execution.")
            return False

    def analyze(self) -> Dict[str, Any]:
        self.logger.info("Analyzing collected NFS misconfiguration findings...")
        analysis_results = {
            "exploitable": False,
            "ai_context": "",
            "recommendations": []
        }

        if not self.findings:
            analysis_results["ai_context"] = self._generate_ai_context(
                f"No dangerous NFS misconfigurations found on the system."
            )
            return analysis_results

        exploitable_found = False
        for finding in self.findings:
            exploit_suggestion = ""
            if finding["misconfig_type"] == "no_root_squash":
                exploit_suggestion = f"The NFS export '{finding['export_line']}' has 'no_root_squash'. If you can mount this share as root, you can create SUID binaries or modify system files to gain root on the NFS server."
                exploitable_found = True
            elif finding["misconfig_type"] == "potentially_insecure_rw":
                exploit_suggestion = f"The NFS export '{finding['export_line']}' has read/write access. While not directly exploitable, it could be combined with other vulnerabilities (e.g., weak permissions on the share) to gain unauthorized access or privilege escalation."

            self.exploitable_findings.append({
                "type": "NFS Misconfiguration",
                "severity": finding["severity"],
                "description": f"NFS export with '{finding['misconfig_type']}' option found: {finding['export_line']}.",
                "exploit": exploit_suggestion,
                "confidence": "high" if finding["misconfig_type"] == "no_root_squash" else "medium"
            })

        analysis_results["exploitable"] = exploitable_found
        analysis_results["ai_context"] = self._generate_ai_context(
            f"Identified {len(self.exploitable_findings)} potentially exploitable NFS misconfigurations. "
            f"Highest severity: {max([f['severity'] for f in self.exploitable_findings], key=self._severity_to_int) if self.exploitable_findings else 'none'}."
        )
        analysis_results["recommendations"] = self._generate_recommendations(self.exploitable_findings)
        return analysis_results

    def recommend(self) -> Dict[str, Any]:
        if not self.exploitable_findings:
            return {'action': 'monitor', 'reason': 'No immediately exploitable NFS misconfigurations found.'}

        critical_findings = [f for f in self.exploitable_findings if f['severity'] == 'critical']

        if critical_findings:
            target_finding = critical_findings[0]
            return {
                'action': 'exploit',
                'target': f"NFS Export: {target_finding['description']}",
                'technique': target_finding['exploit'],
                'confidence': 'high',
                'safe_mode_allowed': False # Exploiting NFS misconfigs can be destructive
            }
        else:
            medium_findings = [f for f in self.exploitable_findings if f['severity'] == 'medium']
            if medium_findings:
                target_finding = medium_findings[0]
                return {
                    'action': 'investigate',
                    'target': f"NFS Export: {target_finding['description']}",
                    'technique': target_finding['exploit'],
                    'confidence': 'medium',
                    'safe_mode_allowed': True # Investigation is safe
                }

        return {'action': 'monitor', 'reason': 'Low severity NFS findings only.'}

    def _log_finding(self, export_line: str, misconfig_type: str, severity: str) -> None:
        if misconfig_type == "no_root_squash":
            self.logger.critical(f"NFS export with no_root_squash found: {export_line}")
        elif misconfig_type == "potentially_insecure_rw":
            self.logger.warning(f"NFS export with read/write access found: {export_line}")

        self.findings.append({
            "export_line": export_line,
            "misconfig_type": misconfig_type,
            "severity": severity
        })

    def _severity_to_int(self, severity: str) -> int:
        return {"low": 0, "medium": 1, "high": 2, "critical": 3}.get(severity.lower(), -1)
