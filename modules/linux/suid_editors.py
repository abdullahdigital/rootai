from modules.linux.base import LinuxModule
from core.executor import Executor
from core.validator import Validator
from utils.logger import Logger

from typing import Dict, Any, List

class SUIDEditors(LinuxModule):
    def __init__(self, logger: Logger, executor: Executor, validator: Validator, config: Dict[str, Any], module_name: str, technique_id: int = 1008):
        super().__init__(
            logger=logger,
            executor=executor,
            validator=validator,
            config=config,
            module_name=module_name,
            technique_id=technique_id,
            description="Detects SUID/SGID text editors that can be abused for privilege escalation."
        )
        self.exploitable_findings: List[Dict[str, Any]] = []
        self.common_editors = [
            "/usr/bin/vim",
            "/usr/bin/vi",
            "/usr/bin/nano",
            "/usr/bin/emacs",
            "/usr/bin/pico",
            "/usr/bin/ed"
        ]

    def check(self) -> bool:
        self.logger.info("Scanning for SUID/SGID text editors...")

        for editor_path in self.common_editors:
            if self.validator.validate_path(editor_path):
                # Check if the editor exists and has SUID/SGID bit set
                find_command = f"find {editor_path} -perm /u=s,g=s -type f 2>/dev/null"
                find_output = self.executor.run_command(find_command)

                if find_output.get("stdout"):
                    self.exploitable_findings.append({
                        "type": "SUID/SGID Text Editor",
                        "description": f"Text editor {editor_path} has SUID/SGID bit set. This can be abused to execute commands with elevated privileges, typically by spawning a shell from within the editor.",
                        "file": editor_path,
                        "severity": "Critical"
                    })
                    self.logger.critical(f"SUID/SGID text editor found: {editor_path}")
        return len(self.exploitable_findings) > 0

    def analyze(self) -> Dict[str, Any]:
        self.logger.info("Analyzing SUID/SGID text editor findings...")
        if not self.exploitable_findings:
            return {
                "exploitable": False,
                "ai_context": self._generate_ai_context("No SUID/SGID text editor vulnerabilities found."),
                "recommendations": []
            }

        analysis_results = {
            "exploitable": True,
            "ai_context": self._generate_ai_context(
                f"Identified {len(self.exploitable_findings)} potentially exploitable SUID/SGID text editor issues. "
                f"Highest severity: {max([f['severity'] for f in self.exploitable_findings], key=self._severity_to_int) if self.exploitable_findings else 'none'}."
            ),
            "recommendations": self._generate_recommendations(self.exploitable_findings)
        }
        return analysis_results

    def recommend(self) -> Dict[str, Any]:
        if not self.exploitable_findings:
            return {"action": "None", "reason": "No exploitable SUID/SGID text editor vulnerabilities found."}
        
        return self._generate_recommendations(self.exploitable_findings)

    def _severity_to_int(self, severity: str) -> int:
        return {"low": 0, "medium": 1, "high": 2, "critical": 3}.get(severity.lower(), -1)
