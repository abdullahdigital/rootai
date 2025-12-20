from modules.linux.base import Module
from core.executor import Executor
from utils.logger import Logger
from core.validator import Validator
from typing import Dict, Any

class LDPreload(Module):
    def __init__(self, logger: Logger, executor: Executor, validator: Validator, config: Dict[str, Any], module_name: str, technique_id: int):
        super().__init__(logger, executor, validator, config, module_name, technique_id, "Detects misconfigurations related to LD_PRELOAD that can lead to privilege escalation.")

    def check(self) -> bool:
        self.logger.info("Checking for LD_PRELOAD misconfigurations...")
        found_issues = False

        # Check for LD_PRELOAD environment variable in /etc/environment or /etc/profile
        self.logger.debug("Checking /etc/environment and /etc/profile for LD_PRELOAD...")
        for env_file in ["/etc/environment", "/etc/profile"]:
            if self.validator.validate_path(env_file):
                grep_command = f"grep -E 'LD_PRELOAD' {env_file} 2>/dev/null"
                grep_output = self.executor.run_command(grep_command)
                if grep_output.get("stdout"):
                    self.results["potential_vectors"].append({
                        "type": "LD_PRELOAD Environment Variable",
                        "description": f"LD_PRELOAD environment variable found in {env_file}. If set globally, this could be abused for privilege escalation.",
                        "file": env_file,
                        "content": grep_output["stdout"].strip(),
                        "severity": "High"
                    })
                    self.logger.warning(f"LD_PRELOAD found in {env_file}.")
                    found_issues = True

        # Check for /etc/ld.so.preload file
        self.logger.debug("Checking for /etc/ld.so.preload file...")
        ld_so_preload_file = "/etc/ld.so.preload"
        if self.validator.validate_path(ld_so_preload_file):
            ls_command = f"ls -l {ld_so_preload_file} 2>/dev/null"
            ls_output = self.executor.run_command(ls_command)
            if ls_output.get("stdout"):
                self.results["potential_vectors"].append({
                    "type": "/etc/ld.so.preload file exists",
                    "description": f"The file {ld_so_preload_file} exists. This file can be used to preload shared libraries globally, which can be abused for privilege escalation if writable by a low-privileged user.",
                    "file": ld_so_preload_file,
                    "severity": "Critical"
                })
                self.logger.critical(f"/etc/ld.so.preload file exists: {ls_output['stdout'].strip()}")
                found_issues = True
        
        self.logger.info("LD_PRELOAD misconfiguration check completed.")
        return found_issues

    def analyze(self) -> Dict[str, Any]:
        if not self.results.get("potential_vectors"):
            return {'exploitable': []}
        
        exploitable_findings = []
        for vector in self.results["potential_vectors"]:
            exploitable_findings.append({
                'type': vector['type'],
                'description': vector['description'],
                'severity': vector['severity'],
                'file': vector['file']
            })
        
        return {
            'exploitable': exploitable_findings,
            'ai_context': f"Found {len(exploitable_findings)} potential LD_PRELOAD privilege escalation vectors."
        }

    def recommend(self, findings: Dict[str, Any]) -> str:
        """
        Provide recommendations for mitigating risks found by this module.
        """
        if not findings or not findings.get("exploitable"):
            return "No specific recommendations. No LD_PRELOAD related misconfigurations found."

        recommendations = ["To mitigate LD_PRELOAD related privilege escalation risks:"]
        for finding in findings["exploitable"]:
            if finding['type'] == "LD_PRELOAD Environment Variable":
                recommendations.append(f"- Remove or restrict the `LD_PRELOAD` environment variable from global configuration files like `{finding['file']}`. Ensure it is not set system-wide unless absolutely necessary and properly secured.")
            elif finding['type'] == "/etc/ld.so.preload file exists":
                recommendations.append(f"- Review the file `{finding['file']}`. If it's not intentionally used, remove it. If it is, ensure its permissions are highly restrictive (e.g., `600 root:root`) and that its content is legitimate and not writable by unprivileged users.")
        
        recommendations.append("- Implement AppArmor or SELinux policies to restrict the use of `LD_PRELOAD` for critical processes.")
        recommendations.append("- Regularly audit system-wide environment variables and shared library preload configurations.")
        
        return "\n".join(recommendations)
