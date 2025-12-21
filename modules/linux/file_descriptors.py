from modules.linux.base import LinuxModule
from core.executor import Executor
from utils.logger import Logger
from core.validator import Validator
from typing import Dict, Any, List

class FileDescriptors(LinuxModule):
    def __init__(self, logger: Logger, executor: Executor, validator: Validator, config: Dict[str, Any], module_name: str, technique_id: int = 1013):
        super().__init__(
            logger=logger,
            executor=executor,
            validator=validator,
            config=config,
            module_name=module_name,
            technique_id=technique_id,
            description="Detects processes with interesting open file descriptors that could lead to privilege escalation."
        )
        self.exploitable_findings: List[Dict[str, Any]] = []

    def check(self) -> bool:
        self.exploitable_findings = []
        
        # Find all processes
        try:
            output = self.executor.run_command("ps -eo pid,cmd")
            if output['returncode'] != 0:
                self.logger.error(f"Failed to list processes: {output['stderr']}")
                return False
            processes = output.stdout.strip().split('\n')[1:] # Skip header
        except Exception as e:
            self.logger.error(f"Error running ps command: {e}")
            return False

        sensitive_files = ["/etc/shadow", "/etc/passwd", "/etc/sudoers", "/var/log/auth.log", "/var/log/secure"]
        
        for line in processes:
            parts = line.strip().split(maxsplit=1)
            if len(parts) < 2:
                continue
            pid = parts[0]
            cmdline = parts[1]

            try:
                # Use lsof to find open files for each process
                lsof_output = self.executor.run_command(f"lsof -p {pid}", shell=True)
                if lsof_output['returncode'] == 0:
                    for lsof_line in lsof_output['stdout'].strip().split('\n'):
                        for s_file in sensitive_files:
                            if s_file in lsof_line:
                                self.exploitable_findings.append({
                                    'type': 'Sensitive File Descriptor Exposure',
                                    'description': f'Process {pid} ({cmdline}) has an open file descriptor to {s_file}.',
                                    'severity': 'High',
                                    'file': s_file,
                                    'pid': pid,
                                    'cmdline': cmdline
                                })
                                break # Found sensitive file for this lsof_line, move to next
            except Exception as e:
                self.logger.debug(f"Could not check FDs for PID {pid}: {e}")
                continue
        
        return len(self.exploitable_findings) > 0

    def analyze(self) -> Dict[str, Any]:
        self.logger.info("Analyzing collected file descriptor findings...")
        if not self.exploitable_findings:
            return {
                "exploitable": False,
                "ai_context": self._generate_ai_context("No sensitive file descriptor exposures found."),
                "recommendations": []
            }

        analysis_results = {
            "exploitable": True,
            "ai_context": self._generate_ai_context(
                f"Identified {len(self.exploitable_findings)} potentially exploitable file descriptor exposures. "
                f"Highest severity: {max([f['severity'] for f in self.exploitable_findings], key=self._severity_to_int) if self.exploitable_findings else 'none'}."
            ),
            "recommendations": self._generate_recommendations(self.exploitable_findings)
        }
        return analysis_results

    def recommend(self) -> Dict[str, Any]:
        if not self.exploitable_findings:
            return {"action": "None", "reason": "No sensitive file descriptor exposures found."}

        return self._generate_recommendations(self.exploitable_findings)

    def _severity_to_int(self, severity: str) -> int:
        return {"low": 0, "medium": 1, "high": 2, "critical": 3}.get(severity.lower(), -1)
