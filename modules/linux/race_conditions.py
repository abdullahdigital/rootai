from modules.linux.base import LinuxModule
from core.executor import Executor
from utils.logger import Logger
from core.validator import Validator
from typing import Dict, Any, List

class RaceConditions(LinuxModule):
    def __init__(self, logger: Logger, executor: Executor, validator: Validator, config: Dict[str, Any], module_name: str, technique_id: int = 1010):
        super().__init__(
            logger=logger,
            executor=executor,
            validator=validator,
            config=config,
            module_name=module_name,
            technique_id=technique_id,
            description="Detects potential race conditions in temporary file creation or other sensitive operations."
        )
        self.exploitable_findings: List[Dict[str, Any]] = []
        self.temp_dirs = ["/tmp", "/var/tmp", "/dev/shm"]

    def check(self) -> bool:
        self.logger.info("Scanning for potential race conditions in temporary file creation...")
        
        for temp_dir in self.temp_dirs:
            if self.validator.validate_path(temp_dir):
                # Check for world-writable directories
                find_command = f"find {temp_dir} -maxdepth 0 -perm -o+w -type d 2>/dev/null"
                find_output = self.executor.run_command(find_command)
                if find_output.get("stdout"):
                    self.exploitable_findings.append({
                        "type": "World-Writable Temporary Directory",
                        "description": f"Temporary directory {temp_dir} is world-writable. This can be abused for race conditions by creating symbolic links to sensitive files.",
                        "file": temp_dir,
                        "severity": "High"
                    })
                    self.logger.warning(f"World-writable temporary directory found: {temp_dir}")

                # Check for insecure file creation patterns (e.g., mktemp without -u)
                # This is harder to detect statically, often requires dynamic analysis or source code review.
                # For now, we'll focus on directory permissions.
        
        return len(self.exploitable_findings) > 0

    def analyze(self) -> Dict[str, Any]:
        self.logger.info("Analyzing collected race condition findings...")
        if not self.exploitable_findings:
            return {
                "exploitable": False,
                "ai_context": self._generate_ai_context("No race condition vulnerabilities found."),
                "recommendations": []
            }

        analysis_results = {
            "exploitable": True,
            "ai_context": self._generate_ai_context(
                f"Identified {len(self.exploitable_findings)} potentially exploitable race condition issues. "
                f"Highest severity: {max([f['severity'] for f in self.exploitable_findings], key=self._severity_to_int) if self.exploitable_findings else 'none'}."
            ),
            "recommendations": self._generate_recommendations(self.exploitable_findings)
        }
        return analysis_results

    def recommend(self) -> Dict[str, Any]:
        if not self.exploitable_findings:
            return {"action": "None", "reason": "No exploitable race condition vulnerabilities found."}
        
        return self._generate_recommendations(self.exploitable_findings)

    def _severity_to_int(self, severity: str) -> int:
        return {"low": 0, "medium": 1, "high": 2, "critical": 3}.get(severity.lower(), -1)


