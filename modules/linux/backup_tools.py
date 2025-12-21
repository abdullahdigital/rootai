from modules.linux.base import Module
from utils.logger import Logger
from modules.linux.base import LinuxModule
from core.executor import Executor
from core.validator import Validator

from typing import Dict, Any, List

class BackupTools(LinuxModule):
    def __init__(self, logger: Logger, executor: Executor, validator: Validator, config: Dict[str, Any], module_name: str, technique_id: int):
        super().__init__(
            logger=logger,
            executor=executor,
            validator=validator,
            config=config,
            module_name=module_name,
            technique_id=technique_id,
            description="Detects insecure configurations in backup tools and related files."
        )
        self.backup_tool_paths = [
            "/etc/backup.d/", "/etc/duplicity/", "/etc/rsync.conf", "/etc/rdiff-backup.conf",
            "/var/backups/", "/var/lib/backups/", "/root/backups/", "/home/*/backups/"
        ]
        self.backup_tool_keywords = ["backup", "dump", "restore", "archive", "tar", "zip", "duplicity", "rsync", "rdiff-backup"]

    def check(self) -> bool:
        self.logger.info("Scanning for insecure backup tool configurations...")

        # Check common backup tool configuration directories and files
        for path_pattern in self.backup_tool_paths:
            if self.validator.is_safe_pattern(path_pattern):
                find_command = f"find {path_pattern} -type f -o -type d 2>/dev/null"
                find_output = self.executor.run_command(find_command)
                if find_output.get("stdout"):
                    found_items = find_output["stdout"].strip().splitlines()
                    for item in found_items:
                        if self.validator.is_safe_path(item):
                            # Check for insecure permissions
                            permissions_command = f"stat -c '%a %U %G' {item}"
                            permissions_output = self.executor.run_command(permissions_command)
                            if permissions_output.get("stdout"):
                                mode, owner, group = permissions_output["stdout"].strip().split()
                                # Check for world-writable or group-writable if not root/owner
                                if int(mode[1]) >= 6 or int(mode[2]) >= 6: # Group or Other has write permissions
                                    self.exploitable_findings.append({
                                        "type": "Insecure Backup Configuration/File Permissions",
                                        "description": f"Backup related item {item} has insecure permissions (mode: {mode}, owner: {owner}, group: {group}).",
                                        "file": item,
                                        "permissions": mode,
                                        "owner": owner,
                                        "group": group,
                                        "severity": "High"
                                    })
                            
                            # Check file content for sensitive information or insecure configurations
                            if self.executor.is_file(item):
                                for keyword in self.backup_tool_keywords:
                                    grep_command = f"grep -i -E '{keyword}|password|key|credential' {item} 2>/dev/null"
                                    grep_output = self.executor.run_command(grep_command, shell=True)
                                    if grep_output.get("stdout"):
                                        self.exploitable_findings.append({
                                            "type": "Sensitive Information in Backup Configuration",
                                            "description": f"Backup related file {item} contains sensitive information or insecure configuration keywords.",
                                            "file": item,
                                            "matches": grep_output["stdout"].strip().splitlines(),
                                            "severity": "Critical"
                                        })

        # Check for backup scripts in common locations
        script_locations = ["/usr/local/bin/", "/opt/", "/etc/cron.d/", "/etc/cron.hourly/", "/etc/cron.daily/", "/etc/cron.weekly/", "/etc/cron.monthly/"]
        for location in script_locations:
            if self.validator.is_safe_path(location):
                for keyword in self.backup_tool_keywords:
                    find_script_command = f"find {location} -name '*{keyword}*.sh' -o -name '*{keyword}*.py' -o -name '*{keyword}*.pl' 2>/dev/null"
                    find_script_output = self.executor.run_command(find_script_command)
                    if find_script_output.get("stdout"):
                        found_scripts = find_script_output["stdout"].strip().splitlines()
                        for script in found_scripts:
                            if self.validator.is_safe_path(script):
                                # Check for insecure permissions on scripts
                                permissions_command = f"stat -c '%a %U %G' {script}"
                                permissions_output = self.executor.run_command(permissions_command)
                                if permissions_output.get("stdout"):
                                    mode, owner, group = permissions_output["stdout"].strip().split()
                                    if int(mode[1]) >= 6 or int(mode[2]) >= 6:
                                        self.exploitable_findings.append({
                                        "type": "Insecure Backup Script Permissions",
                                        "description": f"Backup script {script} has insecure permissions (mode: {mode}, owner: {owner}, group: {group}).",
                                        "file": script,
                                        "permissions": mode,
                                        "owner": owner,
                                        "group": group,
                                        "severity": "High"
                                    })
                                # Check script content for sensitive info or insecure commands
                                grep_script_command = f"grep -i -E 'password|key|credential|sudo|root' {script} 2>/dev/null"
                                grep_script_output = self.executor.run_command(grep_script_command)
                                if grep_script_output.get("stdout"):
                                    self.exploitable_findings.append({
                                        "type": "Sensitive Information/Insecure Commands in Backup Script",
                                        "description": f"Backup script {script} contains sensitive information or insecure commands.",
                                        "file": script,
                                        "matches": grep_script_output["stdout"].strip().splitlines(),
                                        "severity": "Critical"
                                    })
        return len(self.exploitable_findings) > 0

    def analyze(self) -> Dict[str, Any]:
        self.logger.info("Analyzing collected backup tool findings...")
        if not self.exploitable_findings:
            return {
                "exploitable": False,
                "ai_context": self._generate_ai_context("No insecure backup tool configurations found."),
                "recommendations": []
            }

        analysis_results = {
            "exploitable": True,
            "ai_context": self._generate_ai_context(
                f"Identified {len(self.exploitable_findings)} potentially exploitable insecure backup tool configurations. "
                f"Highest severity: {max([f['severity'] for f in self.exploitable_findings], key=self._severity_to_int) if self.exploitable_findings else 'none'}."
            ),
            "recommendations": self._generate_recommendations(self.exploitable_findings)
        }
        return analysis_results

    def recommend(self) -> Dict[str, Any]:
        if not self.exploitable_findings:
            return self._generate_recommendations([])

        recommendations = []
        for finding in self.exploitable_findings:
            if finding['type'] == "Insecure Backup Configuration/File Permissions":
                recommendations.append(f"Restrict permissions on {finding['file']} (current mode: {finding.get('permissions', 'N/A')}) to prevent unauthorized access. Use `chmod` to set appropriate permissions (e.g., 600 or 640).")
            elif finding['type'] == "Sensitive Information in Backup Configuration":
                recommendations.append(f"Review {finding['file']} for sensitive information and remove it. Ensure credentials are not stored in plain text.")
            elif finding['type'] == "Insecure Backup Script Permissions":
                recommendations.append(f"Restrict permissions on backup script {finding['file']} (current mode: {finding.get('permissions', 'N/A')}) to prevent unauthorized modification or execution.")
            elif finding['type'] == "Sensitive Information/Insecure Commands in Backup Script":
                recommendations.append(f"Review backup script {finding['file']} for sensitive information or insecure commands. Remove sensitive data and ensure commands are secure.")
        
        return self._generate_recommendations(recommendations)