from modules.linux.base import LinuxModule
from core.executor import Executor
from core.validator import Validator
from utils.logger import Logger

from typing import Dict, Any, List

class FilesystemACLs(LinuxModule):
    def __init__(self, logger: Logger, executor: Executor, validator: Validator, config: Dict[str, Any], module_name: str, technique_id: int):
        super().__init__(
            logger=logger,
            executor=executor,
            validator=validator,
            config=config,
            module_name=module_name,
            technique_id=technique_id,
            description="Detects insecure filesystem ACLs (Access Control Lists) that could lead to privilege escalation."
        )
        self.exploitable_findings: List[Dict[str, Any]] = []
        self.sensitive_paths = [
            "/etc/passwd", "/etc/shadow", "/etc/sudoers", "/etc/sudoers.d/",
            "/etc/crontab", "/etc/fstab", "/etc/hosts", "/etc/network/interfaces",
            "/var/log/", "/var/mail/", "/var/spool/cron/", "/var/www/html/",
            "/root/", "/home/"
        ]

    def check(self) -> bool:
        self.logger.info("Scanning for insecure filesystem ACLs...")

        # Check if getfacl is available
        which_getfacl_command = "which getfacl"
        which_getfacl_output = self.executor.run_command(which_getfacl_command)
        if not which_getfacl_output.get("stdout"):
            self.logger.info("getfacl not found on the system. Skipping ACL checks.")
            return False

        for path in self.sensitive_paths:
            if self.validator.is_safe_path(path):
                # Use find to get all files and directories under the sensitive path
                find_command = f"find {path} -xdev -print 2>/dev/null"
                find_output = self.executor.run_command(find_command)

                if find_output.get("stdout"):
                    items_to_check = find_output["stdout"].strip().splitlines()
                    for item in items_to_check:
                        if self.validator.is_safe_path(item):
                            getfacl_command = f"getfacl {item} 2>/dev/null"
                            getfacl_output = self.executor.run_command(getfacl_command)

                            if getfacl_output.get("stdout"):
                                acls = getfacl_output["stdout"].strip().splitlines()
                                for acl_line in acls:
                                    # Look for ACLs that grant write permissions to non-owner/group users/groups
                                    # This is a simplified check, a more robust one would parse `getfacl` output more thoroughly
                                    if (acl_line.startswith("user:") or acl_line.startswith("group:")) and ",w" in acl_line:
                                        # Exclude owner and owning group from being flagged as insecure ACLs
                                        # This is a basic heuristic, might need refinement based on specific scenarios
                                        if not (acl_line.startswith("user::") or acl_line.startswith("group::")):
                                            self.exploitable_findings.append({
                                                "type": "Insecure Filesystem ACL",
                                                "description": f"Insecure ACL found on {item}: {acl_line}. Grants write permissions to a non-owner/group entity.",
                                                "file": item,
                                                "acl_entry": acl_line,
                                                "severity": "High"
                                            })
        return len(self.exploitable_findings) > 0

    def analyze(self) -> Dict[str, Any]:
        self.logger.info("Analyzing collected filesystem ACL findings...")
        if not self.exploitable_findings:
            return {
                "exploitable": False,
                "ai_context": self._generate_ai_context("No insecure filesystem ACLs found."),
                "recommendations": []
            }

        analysis_results = {
            "exploitable": True,
            "ai_context": self._generate_ai_context(
                f"Identified {len(self.exploitable_findings)} potentially exploitable insecure filesystem ACL issues. "
                f"Highest severity: {max([f['severity'] for f in self.exploitable_findings], key=self._severity_to_int) if self.exploitable_findings else 'none'}."
            ),
            "recommendations": self._generate_recommendations(self.exploitable_findings)
        }
        return analysis_results

    def recommend(self) -> Dict[str, Any]:
        return self._generate_recommendations(self.exploitable_findings)