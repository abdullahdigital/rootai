from modules.linux.base import Module
from utils.logger import Logger
from core.executor import Executor
from core.validator import Validator
from typing import Dict, Any

class GTFOBins(Module):
    def __init__(self, logger: Logger, executor: Executor, validator: Validator, config: Dict[str, Any], module_name: str, technique_id: int):
        super().__init__(logger, executor, validator, config, module_name, technique_id, "Detects binaries that can be abused for privilege escalation using GTFOBins techniques.")
        # A list of common binaries found in GTFOBins that can be abused for privilege escalation
        self.gtfobins_list = [
            "awk", "bash", "busybox", "cat", "chmod", "cp", "curl", "dash", "diff",
            "docker", "ed", "env", "find", "flock", "gdb", "git", "less", "ln",
            "make", "more", "mount", "mv", "nano", "nc", "nice", "nl", "nmap",
            "openssl", "perl", "php", "python", "readelf", "rsync", "ruby", "sed",
            "setarch", "sh", "socat", "sort", "ssh", "strace", "sudo", "systemctl",
            "tar", "taskset", "time", "unzip", "vi", "vim", "wget", "xxd", "zip",
            "zsh"
        ]
        self.results = {"findings": [], "potential_vectors": []}

    def check(self) -> bool:
        self.logger.info(f"Running {self.module_name} check...")
        found_gtfobins = []
        for binary in self.gtfobins_list:
            command = f"which {binary}"
            output = self.executor.run_command(command)
            if output.get("stdout"):
                path = output["stdout"].strip()
                if path:
                    found_gtfobins.append(path)
                    self.results["findings"].append(f"GTFOBin found: {path}")
                    self.results["potential_vectors"].append({
                        "type": "GTFOBin - Potential Privilege Escalation",
                        "description": f"The binary '{binary}' is present at {path} and is listed on GTFOBins. This binary can often be abused for privilege escalation. Refer to GTFOBins for specific exploitation techniques.",
                        "file": path,
                        "severity": "High"
                    })
        
        if not found_gtfobins:
            self.logger.info("No GTFOBins binaries found on the system.")
            return False
        else:
            self.logger.info(f"Found {len(found_gtfobins)} potential GTFOBins binaries.")
            return True

    def analyze(self) -> Dict[str, Any]:
        if not self.results.get("potential_vectors"):
            self.exploitable_findings = []
            return {'exploitable_findings': []}
        
        exploitable_findings = []
        for vector in self.results["potential_vectors"]:
            exploitable_findings.append({
                'type': vector['type'],
                'description': vector['description'],
                'severity': vector['severity'],
                'file': vector['file']
            })
        self.exploitable_findings = exploitable_findings
        return {
            'exploitable_findings': self.exploitable_findings,
            'ai_context': f"Found {len(self.exploitable_findings)} potential GTFOBins privilege escalation vectors."
        }

    def recommend(self) -> Dict[str, Any]:
        """
        Provide recommendations for mitigating risks found by this module.
        """
        if not self.exploitable_findings:
            return {
                'action': 'monitor',
                'reason': 'No specific recommendations. No GTFOBins found or no immediate exploitation vectors identified.',
                'safe_mode_allowed': True
            }

        recommendations = ["To mitigate risks associated with GTFOBins:"]
        for finding in self.exploitable_findings:
            recommendations.append(f"- The binary '{finding['file']}' is a known GTFOBin. Review its permissions and ensure it is not executable by unprivileged users if not strictly necessary. Consult GTFOBins.github.io for specific mitigation strategies for '{finding['file']}'.")
        
        recommendations.append("- Regularly audit binaries on the system against the GTFOBins list.")
        recommendations.append("- Implement AppArmor or SELinux policies to restrict the capabilities of potentially abusable binaries.")
        
        return {
            'action': 'manual',
            'reason': "\n".join(recommendations),
            'safe_mode_allowed': True
        }

    def exploit(self) -> Dict[str, Any]:
        self.logger.info("Attempting to exploit GTFOBins...")
        if not self.results.get("potential_vectors"):
            return {"success": False, "message": "No exploitable GTFOBins found."}

        # Placeholder for actual exploitation logic
        # This would involve iterating through self.results["potential_vectors"]
        # and attempting to execute the GTFOBin with its known exploit string.
        # For now, we'll just report on the first finding and suggest manual steps.
        first_finding = self.results["potential_vectors"][0]
        self.logger.info(f"Attempting to use first GTFOBin finding: {first_finding['description']}")

        return {
            "success": False,
            "message": f"Manual exploitation required for: {first_finding['description']}. Refer to GTFOBins.github.io for exploitation techniques.",
            "finding": first_finding
        }