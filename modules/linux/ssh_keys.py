from modules.linux.base import LinuxModule
from core.executor import Executor
from core.logger import Logger
from core.validator import Validator
from typing import Dict, Any, List
import os

class SSHKeys(LinuxModule):
    def __init__(self, logger: Logger, executor: Executor, validator: Validator, config: Dict[str, Any]):
        super().__init__(
            logger=logger,
            executor=executor,
            validator=validator,
            config=config,
            module_name="SSHKeys",
            technique_id=13, # Continuing from technique_id 12 for credential_hunt.py
            description="Detects insecure SSH key configurations and permissions that could lead to privilege escalation."
        )
        self.findings: List[Dict[str, Any]] = []

    def _log_finding(self, **kwargs) -> None:
        self.logger.warning(f"Found insecure SSH key configuration: {kwargs.get('description')}")
        self.findings.append(kwargs)

    def check(self) -> bool:
        self.logger.info("Checking for insecure SSH key configurations...")
        found_any = False

        # Find all .ssh directories and check permissions
        self.logger.debug("Searching for .ssh directories...")
        find_ssh_dirs_command = "find /home -type d -name '.ssh' 2>/dev/null"
        ssh_dirs_output = self.executor.execute_safe_command(find_ssh_dirs_command)
        if ssh_dirs_output.get("stdout"):
            ssh_dirs = ssh_dirs_output["stdout"].strip().splitlines()
            for ssh_dir in ssh_dirs:
                if self.validator.is_safe_path(ssh_dir):
                    # Check permissions of the .ssh directory
                    permissions_command = f"stat -c '%a' {ssh_dir}"
                    permissions_output = self.executor.execute_safe_command(permissions_command)
                    if permissions_output.get("stdout"):
                        mode = permissions_output["stdout"].strip()
                        # Insecure if group or other have write permissions (e.g., 77x, 7x7, 76x, 7x6)
                        # Best practice for .ssh directory is 700 (rwx------)
                        if int(mode, 8) & 0o077 != 0: # Check if group or others have any permissions
                            self._log_finding(
                                type="Insecure SSH Directory Permissions",
                                description=f"The SSH directory {ssh_dir} has insecure permissions (mode: {mode}). Group or other users have access, which could allow unauthorized modification of SSH keys or addition of new authorized keys.",
                                file=ssh_dir,
                                permissions=mode,
                                severity="critical" # Elevated to critical due to direct impact on SSH access
                            )
                            found_any = True

                    # Check permissions of authorized_keys and private keys
                    for key_file_pattern in [f"{ssh_dir}/authorized_keys", f"{ssh_dir}/id_rsa", f"{ssh_dir}/id_dsa", f"{ssh_dir}/id_ecdsa", f"{ssh_dir}/id_ed25519"]:
                        find_key_command = f"find {key_file_pattern} -type f 2>/dev/null"
                        key_output = self.executor.execute_safe_command(find_key_command)
                        if key_output.get("stdout"):
                            key_files = key_output["stdout"].strip().splitlines()
                            for key_file in key_files:
                                if self.validator.is_safe_path(key_file):
                                    permissions_command = f"stat -c '%a' {key_file}"
                                    permissions_output = self.executor.execute_safe_command(permissions_command)
                                    if permissions_output.get("stdout"):
                                        mode = permissions_output["stdout"].strip()
                                        # Insecure if group or other have any access (e.g., 644, 600 is good)
                                        # Best practice for private keys is 600 (rw-------) and authorized_keys is 600 or 644.
                                        # We'll flag anything allowing group/other access as critical.
                                        if int(mode, 8) & 0o077 != 0: # Check if group or others have any permissions
                                            self._log_finding(
                                                type="Insecure SSH Key Permissions",
                                                description=f"The SSH key file {key_file} has insecure permissions (mode: {mode}). Group or other users have access, which could lead to unauthorized reading or modification of sensitive key material.",
                                                file=key_file,
                                                permissions=mode,
                                                severity="critical"
                                            )
                                            found_any = True

        return found_any

    def analyze(self) -> Dict[str, Any]:
        self.logger.info("Analyzing collected SSH key findings...")
        analysis_results = {
            "exploitable": False,
            "ai_context": "",
            "recommendations": []
        }

        if not self.findings:
            analysis_results["ai_context"] = self._generate_ai_context(
                "No insecure SSH key configurations or permissions found."
            )
            return analysis_results

        exploitable_found = False
        for finding in self.findings:
            exploit_suggestion = ""
            if finding["type"] == "Insecure SSH Directory Permissions":
                exploit_suggestion = f"The SSH directory {finding['file']} has insecure permissions (mode: {finding['permissions']}). A malicious user might modify SSH keys or add unauthorized keys. Investigate if any unauthorized keys have been added or if existing keys have been tampered with. If write access is available, an attacker could replace authorized_keys with their own public key to gain SSH access."
                exploitable_found = True
            elif finding["type"] == "Insecure SSH Key Permissions":
                exploit_suggestion = f"The SSH key file {finding['file']} has insecure permissions (mode: {finding['permissions']}). If this is a private key, it could be read by unauthorized users. If it's an authorized_keys file, it could be modified. Attempt to read the private key if permissions allow, or modify authorized_keys if write access is present, to gain SSH access."
                exploitable_found = True

            self.exploitable_findings.append({
                "type": finding["type"],
                "severity": finding["severity"],
                "description": finding["description"],
                "exploit": exploit_suggestion,
                "confidence": "high"
            })

        analysis_results["exploitable"] = exploitable_found
        analysis_results["ai_context"] = self._generate_ai_context(
            f"Identified {len(self.exploitable_findings)} potentially exploitable insecure SSH key configurations. "
            f"Highest severity: {max([f['severity'] for f in self.exploitable_findings], key=self._severity_to_int) if self.exploitable_findings else 'none'}."
        )
        analysis_results["recommendations"] = self._generate_recommendations(self.exploitable_findings)
        return analysis_results

    def recommend(self) -> Dict[str, Any]:
        if not self.exploitable_findings:
            if self.findings:
                return {
                    'action': 'investigate',
                    'target': 'Raw SSH key findings',
                    'technique': 'Review the raw findings for potential SSH key misconfigurations not classified as immediately exploitable.',
                    'confidence': 'medium',
                    'safe_mode_allowed': True
                }
            else:
                return {'action': 'monitor', 'reason': 'No insecure SSH key configurations or permissions found.'}

        critical_findings = [f for f in self.exploitable_findings if f['severity'] == 'critical']
        high_findings = [f for f in self.exploitable_findings if f['severity'] == 'high']

        if critical_findings:
            target_finding = critical_findings[0]
            target_description = f"File: {target_finding['file']}" if target_finding['type'] == 'Insecure SSH Key Permissions' else f"Directory: {target_finding['file']}"
            return {
                'action': 'exploit',
                'target': target_description,
                'technique': target_finding['exploit'],
                'confidence': 'high',
                'safe_mode_allowed': False # Exploiting SSH keys can be destructive
            }
        elif high_findings:
            target_finding = high_findings[0]
            target_description = f"Directory: {target_finding['file']}"
            return {
                'action': 'exploit',
                'target': target_description,
                'technique': target_finding['exploit'],
                'confidence': 'high',
                'safe_mode_allowed': False # Exploiting SSH directories can be destructive
            }
        else:
            medium_findings = [f for f in self.exploitable_findings if f['severity'] == 'medium']
            if medium_findings:
                target_finding = medium_findings[0]
                target_description = f"File/Directory: {target_finding['file']}"
                return {
                    'action': 'investigate',
                    'target': target_description,
                    'technique': target_finding['exploit'],
                    'confidence': 'medium',
                    'safe_mode_allowed': True # Investigation is safe
                }

        return {'action': 'monitor', 'reason': 'Low severity SSH key findings only.'}

    def _severity_to_int(self, severity: str) -> int:
        return {"low": 0, "medium": 1, "high": 2, "critical": 3}.get(severity.lower(), -1)
