from modules.linux.base import LinuxModule
from core.executor import Executor
from core.logger import Logger
from core.validator import Validator
from typing import Dict, Any, List
import os

class InsecureServices(LinuxModule):
    def __init__(self, logger: Logger, executor: Executor, validator: Validator, config: Dict[str, Any]):
        super().__init__(
            logger=logger,
            executor=executor,
            validator=validator,
            config=config,
            module_name="InsecureServices",
            technique_id=11, # Continuing from technique_id 10 for cron_jobs.py
            description="Detects insecure service configurations that could lead to privilege escalation."
        )
        self.findings: List[Dict[str, Any]] = []
        self.exploitable_findings: List[Dict[str, Any]] = []

    def check(self) -> bool:
        self.logger.info("Checking for insecure service configurations...")
        found_any = False

        # Check for services running as root with weak permissions
        self.logger.debug("Checking for services running as root with weak permissions...")
        command = "systemctl list-units --type=service --all --plain --no-legend | grep 'running' | awk '{print $1}'"
        running_services_output = self.executor.execute_safe_command(command)
        if running_services_output.get("stdout"):
            running_services = running_services_output["stdout"].strip().splitlines()
            for service in running_services:
                # Get service file path
                service_file_command = f"systemctl show {service} -p FragmentPath --value"
                service_file_output = self.executor.execute_safe_command(service_file_command)
                service_file = service_file_output.get("stdout", "").strip()

                if service_file and self.validator.is_safe_path(service_file):
                    # Check permissions of the service file
                    permissions_command = f"stat -c '%a %U %G' {service_file}"
                    permissions_output = self.executor.execute_safe_command(permissions_command)
                    if permissions_output.get("stdout"):
                        permissions_str = permissions_output["stdout"].strip()
                        mode, owner, group = permissions_str.split(' ')
                        # Check for world-writable or group-writable if not owned by root
                        # Mode is octal, so 2 in the third digit means write permission for others
                        # 2 in the second digit means write permission for group
                        # If the service is running as root and the file is writable by a non-root user, it's an issue.
                        # For simplicity, we'll flag if it's world-writable or group-writable and not owned by root.
                        # A more advanced check would involve checking the actual user the service runs as.
                        if (int(mode[2]) % 2 == 1) or (int(mode[1]) % 2 == 1 and owner != "root"): # Check for world-writable or group-writable
                            self._log_finding(
                                service_name=service,
                                service_file=service_file,
                                permissions=mode,
                                owner=owner,
                                group=group,
                                misconfig_type="weak_permissions",
                                severity="high"
                            )
                            found_any = True

        # Check for services with insecure configurations (e.g., ExecStart with no absolute path)
        self.logger.debug("Checking for services with insecure configurations...")
        command = "grep -r 'ExecStart' /etc/systemd/system/ /lib/systemd/system/ 2>/dev/null"
        exec_start_output = self.executor.execute_safe_command(command)
        if exec_start_output.get("stdout"):
            exec_start_lines = exec_start_output["stdout"].strip().splitlines()
            for line in exec_start_lines:
                if "ExecStart=" in line:
                    parts = line.split(':', 1)
                    if len(parts) == 2:
                        file_path = parts[0].strip()
                        exec_command = parts[1].strip()
                        exec_command = exec_command.split('=', 1)[1].strip()
                        # Check if the command is a simple executable name (not a path or special command)
                        # and if it's not an absolute path, it's potentially vulnerable to PATH hijacking.
                        # Also, ensure it's not a shell built-in or a special systemd command prefix.
                        if ' ' not in exec_command and not os.path.isabs(exec_command) and \
                           not exec_command.startswith(('/', '-', '+', '!')):
                            self._log_finding(
                                service_name="unknown", # Cannot easily determine service name from grep output
                                service_file=file_path,
                                exec_command=exec_command,
                                misconfig_type="relative_path_execstart",
                                severity="high" # Elevated to high due to direct PATH hijacking potential
                            )
                            found_any = True
        return found_any

    def analyze(self) -> Dict[str, Any]:
        self.logger.info("Analyzing collected insecure service findings...")
        analysis_results = {
            "exploitable": False,
            "ai_context": "",
            "recommendations": []
        }

        if not self.exploitable_findings:
            analysis_results["ai_context"] = self._generate_ai_context(
                "No insecure service configurations found on the system."
            )
            return analysis_results

        exploitable_found = False
        for finding in self.findings:
            exploit_suggestion = ""
            if finding["misconfig_type"] == "weak_permissions":
                exploit_suggestion = f"The service '{finding['service_name']}' (file: {finding['service_file']}) has weak permissions (mode: {finding['permissions']}). A low-privileged user might be able to modify the service file to execute arbitrary commands as the service user (potentially root)."
                exploitable_found = True
            elif finding["misconfig_type"] == "relative_path_execstart":
                exploit_suggestion = f"The service file '{finding['service_file']}' uses a relative path for 'ExecStart': '{finding['exec_command']}'. If the service runs with elevated privileges, this could be vulnerable to PATH hijacking. A malicious executable placed earlier in the PATH could be executed instead of the intended binary."
                exploitable_found = True

            self.exploitable_findings.append({
                "type": "Insecure Service Configuration",
                "severity": finding["severity"],
                "description": f"Insecure service configuration found: {finding['misconfig_type']} for service {finding.get('service_name', 'unknown')} at {finding['service_file']}.",
                "exploit": exploit_suggestion,
                "confidence": "high" if finding["severity"] == "high" else "medium"
            })

        analysis_results["exploitable"] = exploitable_found
        analysis_results["ai_context"] = self._generate_ai_context(
            f"Identified {len(self.exploitable_findings)} potentially exploitable insecure service configurations. "
            f"Highest severity: {max([f['severity'] for f in self.exploitable_findings], key=self._severity_to_int) if self.exploitable_findings else 'none'}."
        )
        analysis_results["recommendations"] = self._generate_recommendations(self.exploitable_findings)
        return analysis_results

    def recommend(self) -> Dict[str, Any]:
        if not self.exploitable_findings:
            if self.findings:
                # If analyze ran but found no *exploitable* findings, but there were *some* raw findings.
                # This provides a more nuanced recommendation than just 'monitor'.
                return {
                    'action': 'investigate',
                    'target': 'Raw insecure service findings',
                    'technique': 'Review the raw findings for potential misconfigurations not classified as exploitable.',
                    'confidence': 'medium',
                    'safe_mode_allowed': True
                }
            else:
                # No findings at all (neither exploitable nor raw)
                return {'action': 'monitor', 'reason': 'No insecure service configurations found.'}

        high_findings = [f for f in self.exploitable_findings if f['severity'] == 'high']

        if high_findings:
            target_finding = high_findings[0]
            return {
                'action': 'exploit',
                'target': f"Service: {target_finding['description']}",
                'technique': target_finding['exploit'],
                'confidence': 'high',
                'safe_mode_allowed': False # Exploiting services can be destructive
            }
        else:
            medium_findings = [f for f in self.exploitable_findings if f['severity'] == 'medium']
            if medium_findings:
                target_finding = medium_findings[0]
                return {
                    'action': 'investigate',
                    'target': f"Service: {target_finding['description']}",
                    'technique': target_finding['exploit'],
                    'confidence': 'medium',
                    'safe_mode_allowed': True # Investigation is safe
                }

        return {'action': 'monitor', 'reason': 'Low severity insecure service findings only.'}

    def _log_finding(self, **kwargs) -> None:
        self.logger.warning(f"Found insecure service configuration: {kwargs.get('misconfig_type')} for {kwargs.get('service_name', 'unknown')} at {kwargs.get('service_file')}")
        self.findings.append(kwargs)

    def _severity_to_int(self, severity: str) -> int:
        return {"low": 0, "medium": 1, "high": 2, "critical": 3}.get(severity.lower(), -1)
