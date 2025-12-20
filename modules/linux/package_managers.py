from modules.linux.base import LinuxModule
from core.executor import Executor
from utils.logger import Logger
from core.validator import Validator
from typing import Dict, Any

class PackageManagers(LinuxModule):
    def __init__(self, logger: Logger, executor: Executor, validator: Validator, config: Dict[str, Any], module_name: str, technique_id: int = 1015):
        super().__init__(
            logger=logger,
            executor=executor,
            validator=validator,
            config=config,
            module_name=module_name,
            technique_id=technique_id,
            description="Detects misconfigurations or vulnerabilities in package managers that can lead to privilege escalation."
        )
        self.exploitable_findings: List[Dict[str, Any]] = []

    def check(self) -> bool:
        self.logger.info("Checking for package manager misconfigurations...")
        self.exploitable_findings = []

        # Check for insecure apt configurations (e.g., unsigned repositories)
        self.logger.debug("Checking for insecure APT configurations...")
        apt_sources_list_command = "grep -rE 'deb\s+[^\s]+\s+[^\s]+\s+[^\s]+\s+[^\s]+' /etc/apt/sources.list /etc/apt/sources.list.d/ 2>/dev/null"
        apt_sources_output = self.executor.run_command(apt_sources_list_command)
        if apt_sources_output.get("stdout"):
            for line in apt_sources_output["stdout"].strip().splitlines():
                if "[trusted=yes]" in line:
                    self.exploitable_findings.append({
                        "type": "Insecure APT Repository",
                        "description": f"APT source line '{line}' uses '[trusted=yes]'. This disables signature checking for the repository, making the system vulnerable to malicious package injection.",
                        "file": line.split(':')[0],
                        "content": line,
                        "severity": "Critical"
                    })
                    self.logger.critical(f"Insecure APT repository found: {line}")

        # Check for world-writable package manager configuration files
        self.logger.debug("Checking for world-writable package manager config files...")
        package_manager_configs = [
            "/etc/apt/apt.conf",
            "/etc/apt/apt.conf.d/*",
            "/etc/yum.conf",
            "/etc/dnf/dnf.conf",
            "/etc/pacman.conf"
        ]
        for config_file_pattern in package_manager_configs:
            find_command = f"find {config_file_pattern} -type f -perm -o+w 2>/dev/null"
            find_output = self.executor.run_command(find_command)
            if find_output.get("stdout"):
                for file in find_output["stdout"].strip().splitlines():
                    if self.validator.validate_path(file):
                        permissions_command = f"stat -c '%a %U %G' {file}"
                        permissions_output = self.executor.run_command(permissions_command)
                        if permissions_output.get("stdout"):
                            mode, owner, group = permissions_output["stdout"].strip().split()
                            self.exploitable_findings.append({
                                "type": "World-Writable Package Manager Config",
                                "description": f"Package manager configuration file {file} is world-writable (mode: {mode}). An attacker could modify this file to introduce malicious repositories or alter package behavior.",
                                "file": file,
                                "permissions": mode,
                                "owner": owner,
                                "group": group,
                                "severity": "Critical"
                            })
                            self.logger.critical(f"World-writable package manager config: {file}")

        self.logger.info("Package manager misconfiguration check completed.")
        return len(self.exploitable_findings) > 0

    def analyze(self) -> Dict[str, Any]:
        self.logger.info("Analyzing collected package manager findings...")
        if not self.exploitable_findings:
            return {
                "exploitable": False,
                "ai_context": self._generate_ai_context("No package manager misconfigurations found."),
                "recommendations": []
            }

        analysis_results = {
            "exploitable": True,
            "ai_context": self._generate_ai_context(
                f"Identified {len(self.exploitable_findings)} potentially exploitable package manager misconfigurations. "
                f"Highest severity: {max([f['severity'] for f in self.exploitable_findings], key=self._severity_to_int) if self.exploitable_findings else 'none'}."
            ),
            "recommendations": self._generate_recommendations(self.exploitable_findings)
        }
        return analysis_results

    def recommend(self) -> Dict[str, Any]:
        if not self.exploitable_findings:
            return {"action": "None", "reason": "No package manager misconfigurations found."}
        return self._generate_recommendations(self.exploitable_findings)

    def _severity_to_int(self, severity: str) -> int:
        return {"low": 0, "medium": 1, "high": 2, "critical": 3}.get(severity.lower(), -1)
