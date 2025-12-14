from modules.linux.base import Module
from modules.linux.logger import Logger
from modules.linux.executor import Executor
from modules.linux.validator import Validator
from typing import Dict, Any

class BackupTools(Module):
    def __init__(self, logger: Logger, executor: Executor, validator: Validator, config: Dict[str, Any]):
        super().__init__(logger, executor, validator, config, "BackupTools")
        self.description = "Detects insecure configurations in backup tools and related files."
        self.backup_tool_paths = [
            "/etc/backup.d/", "/etc/duplicity/", "/etc/rsync.conf", "/etc/rdiff-backup.conf",
            "/var/backups/", "/var/lib/backups/", "/root/backups/", "/home/*/backups/"
        ]
        self.backup_tool_keywords = ["backup", "dump", "restore", "archive", "tar", "zip", "duplicity", "rsync", "rdiff-backup"]

    def _check_privilege_escalation(self) -> None:
        self.logger.info("Scanning for insecure backup tool configurations...")

        # Check common backup tool configuration directories and files
        for path_pattern in self.backup_tool_paths:
            if self.validator.is_safe_pattern(path_pattern):
                find_command = f"find {path_pattern} -type f -o -type d 2>/dev/null"
                find_output = self.executor.execute_command(find_command)
                if find_output.get("stdout"):
                    found_items = find_output["stdout"].strip().splitlines()
                    for item in found_items:
                        if self.validator.is_safe_path(item):
                            # Check for insecure permissions
                            permissions_command = f"stat -c '%a %U %G' {item}"
                            permissions_output = self.executor.execute_command(permissions_command)
                            if permissions_output.get("stdout"):
                                mode, owner, group = permissions_output["stdout"].strip().split()
                                # Check for world-writable or group-writable if not root/owner
                                if int(mode[1]) >= 6 or int(mode[2]) >= 6: # Group or Other has write permissions
                                    self.results["potential_vectors"].append({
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
                                    grep_output = self.executor.execute_command(grep_command)
                                    if grep_output.get("stdout"):
                                        self.results["potential_vectors"].append({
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
                    find_script_output = self.executor.execute_command(find_script_command)
                    if find_script_output.get("stdout"):
                        found_scripts = find_script_output["stdout"].strip().splitlines()
                        for script in found_scripts:
                            if self.validator.is_safe_path(script):
                                # Check for insecure permissions on scripts
                                permissions_command = f"stat -c '%a %U %G' {script}"
                                permissions_output = self.executor.execute_command(permissions_command)
                                if permissions_output.get("stdout"):
                                    mode, owner, group = permissions_output["stdout"].strip().split()
                                    if int(mode[1]) >= 6 or int(mode[2]) >= 6:
                                        self.results["potential_vectors"].append({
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
                                grep_script_output = self.executor.execute_command(grep_script_command)
                                if grep_script_output.get("stdout"):
                                    self.results["potential_vectors"].append({
                                        "type": "Sensitive Information/Insecure Commands in Backup Script",
                                        "description": f"Backup script {script} contains sensitive information or insecure commands.",
                                        "file": script,
                                        "matches": grep_script_output["stdout"].strip().splitlines(),
                                        "severity": "Critical"
                                    })
