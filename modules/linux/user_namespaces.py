from modules.linux.base import Module
from modules.linux.logger import Logger
from modules.linux.executor import Executor
from modules.linux.validator import Validator
from typing import Dict, Any

class UserNamespaces(Module):
    def __init__(self, logger: Logger, executor: Executor, validator: Validator, config: Dict[str, Any]):
        super().__init__(logger, executor, validator, config, "UserNamespaces")
        self.description = "Detects potential privilege escalation vectors related to user namespaces."

    def _check_privilege_escalation(self) -> None:
        self.logger.info("Scanning for user namespace related vulnerabilities...")

        # Check if unprivileged user namespaces are enabled
        unprivileged_userns_enabled_path = "/proc/sys/kernel/unprivileged_userns_clone"
        if self.validator.is_safe_path(unprivileged_userns_enabled_path):
            cat_command = f"cat {unprivileged_userns_enabled_path}"
            cat_output = self.executor.execute_command(cat_command)
            if cat_output.get("stdout") and cat_output["stdout"].strip() == "1":
                self.results["potential_vectors"].append({
                    "type": "Unprivileged User Namespaces Enabled",
                    "description": "Unprivileged user namespaces are enabled, which can sometimes be abused for privilege escalation, especially in conjunction with other kernel vulnerabilities.",
                    "file": unprivileged_userns_enabled_path,
                    "severity": "Medium"
                })

        # Check for common tools that leverage user namespaces (e.g., unshare, newuidmap, newgidmap)
        # This is more about identifying potential attack surface rather than direct vulnerability
        tools_to_check = ["unshare", "newuidmap", "newgidmap"]
        for tool in tools_to_check:
            which_command = f"which {tool}"
            which_output = self.executor.execute_command(which_command)
            if which_output.get("stdout"):
                tool_path = which_output["stdout"].strip()
                self.results["potential_vectors"].append({
                    "type": "User Namespace Related Tool Found",
                    "description": f"The tool '{tool}' is present at {tool_path}. This tool can be used to create or manage user namespaces, which might be relevant in a privilege escalation scenario.",
                    "file": tool_path,
                    "severity": "Low"
                })

        # Check for specific kernel parameters that might restrict user namespaces (e.g., user.max_user_namespaces)
        max_user_namespaces_path = "/proc/sys/user/max_user_namespaces"
        if self.validator.is_safe_path(max_user_namespaces_path):
            cat_command = f"cat {max_user_namespaces_path}"
            cat_output = self.executor.execute_command(cat_command)
            if cat_output.get("stdout"):
                max_namespaces = cat_output["stdout"].strip()
                if int(max_namespaces) > 0:
                    self.results["potential_vectors"].append({
                        "type": "User Namespace Limit Configured",
                        "description": f"The system allows creation of up to {max_namespaces} user namespaces. While not a direct vulnerability, a high limit could be relevant in certain attack scenarios.",
                        "file": max_user_namespaces_path,
                        "value": max_namespaces,
                        "severity": "Low"
                    })
