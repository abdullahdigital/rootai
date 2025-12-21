from modules.linux.base import LinuxModule
from core.executor import Executor
from utils.logger import Logger
from core.validator import Validator
from typing import Dict, Any, List
import os

class SSHKeys(LinuxModule):
    def __init__(self, logger: Logger, executor: Executor, validator: Validator, config: Dict[str, Any], module_name: str, technique_id: int):
        super().__init__(
            logger=logger,
            executor=executor,
            validator=validator,
            config=config,
            module_name=module_name,
            technique_id=technique_id,
            description="Detects insecure SSH key configurations and permissions that could lead to privilege escalation."
        )
        self.exploitable_findings: List[Dict[str, Any]] = []

    def check(self) -> bool:
        self.logger.info("Checking for insecure SSH key configurations...")
        self.exploitable_findings = []

        # Find all .ssh directories and check permissions
        self.logger.debug("Searching for .ssh directories...")
        find_ssh_dirs_command = "find /home -type d -name '.ssh' 2>/dev/null"
        ssh_dirs_output = self.executor.run_command(find_ssh_dirs_command)
        if ssh_dirs_output.get("stdout"):
            ssh_dirs = ssh_dirs_output["stdout"].strip().splitlines()
            for ssh_dir in ssh_dirs:
                if self.validator.is_safe_path(ssh_dir):
                    # Check permissions of the .ssh directory
                    permissions_command = f"stat -c '%a' {ssh_dir}"
                    permissions_output = self.executor.run_command(permissions_command)
                    if permissions_output.get("stdout"):
                        mode = permissions_output["stdout"].strip()
                        # Insecure if group or other have write permissions (e.g., 77x, 7x7, 76x, 7x6)
                        # Best practice for .ssh directory is 700 (rwx------)
                        if int(mode, 8) & 0o077 != 0: # Check if group or others have any permissions
                            self.exploitable_findings.append({
                                "type": "Insecure SSH Directory Permissions",
                                "description": f"The SSH directory {ssh_dir} has insecure permissions (mode: {mode}). Group or other users have access, which could allow unauthorized modification of SSH keys or addition of new authorized keys.",
                                "file": ssh_dir,
                                "permissions": mode,
                                "severity": "critical" # Elevated to critical due to direct impact on SSH access
                            })

                    # Check permissions of authorized_keys and private keys
                    for key_file_pattern in [f"{ssh_dir}/authorized_keys", f"{ssh_dir}/id_rsa", f"{ssh_dir}/id_dsa", f"{ssh_dir}/id_ecdsa", f"{ssh_dir}/id_ed25519"]:
                        find_key_command = f"find {key_file_pattern} -type f 2>/dev/null"
                        key_output = self.executor.run_command(find_key_command)
                        if key_output.get("stdout"):
                            key_files = key_output["stdout"].strip().splitlines()
                            for key_file in key_files:
                                if self.validator.is_safe_path(key_file):
                                    permissions_command = f"stat -c '%a' {key_file}"
                                    permissions_output = self.executor.run_command(permissions_command)
                                    if permissions_output.get("stdout"):
                                        mode = permissions_output["stdout"].strip()
                                        # Insecure if group or other have any access (e.g., 644, 600 is good)
                                        # Best practice for private keys is 600 (rw-------) and authorized_keys is 600 or 644.
                                        # We'll flag anything allowing group/other access as critical.
                                        if int(mode, 8) & 0o077 != 0: # Check if group or others have any permissions
                                            self.exploitable_findings.append({
                                                "type": "Insecure SSH Key Permissions",
                                                "description": f"The SSH key file {key_file} has insecure permissions (mode: {mode}). Group or other users have access, which could lead to unauthorized reading or modification of sensitive key material.",
                                                "file": key_file,
                                                "permissions": mode,
                                                "severity": "critical"
                                            })

        return len(self.exploitable_findings) > 0

    def analyze(self) -> Dict[str, Any]:
        self.logger.info("Analyzing collected SSH key findings...")
        analysis_results = {
            "exploitable": False,
            "ai_context": "",
            "recommendations": []
        }

        if not self.exploitable_findings:
            analysis_results["ai_context"] = self._generate_ai_context(
                "No insecure SSH key configurations or permissions found."
            )
            return analysis_results

        analysis_results["exploitable"] = len(self.exploitable_findings) > 0
        analysis_results["ai_context"] = self._generate_ai_context(
            f"Identified {len(self.exploitable_findings)} potentially exploitable insecure SSH key configurations. "
            f"Highest severity: {max([f['severity'] for f in self.exploitable_findings], key=self._severity_to_int) if self.exploitable_findings else 'none'}."
        )
        analysis_results["recommendations"] = self._generate_recommendations(self.exploitable_findings)
        return analysis_results

    def recommend(self) -> Dict[str, Any]:
        if not self.exploitable_findings:
            return {"action": "None", "reason": "No insecure SSH key configurations or permissions found."}
        
        return self._generate_recommendations(self.exploitable_findings)
