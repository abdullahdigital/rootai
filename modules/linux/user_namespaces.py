from modules.linux.base import LinuxModule
from core.executor import Executor
from core.validator import Validator
from utils.logger import Logger

from typing import Dict, Any, List

class UserNamespaces(LinuxModule):
    def __init__(self, logger: Logger, executor: Executor, validator: Validator, config: Dict[str, Any], module_name: str, technique_id: int):
        super().__init__(
            logger=logger,
            executor=executor,
            validator=validator,
            config=config,
            module_name=module_name,
            technique_id=technique_id,
            description="Detects potential privilege escalation vectors related to user namespaces."
        )
        self.exploitable_findings: List[Dict[str, Any]] = []

    def check(self) -> bool:
        self.logger.info("Scanning for user namespace related vulnerabilities...")

        # Check if unprivileged user namespaces are enabled
        unprivileged_userns_enabled_path = "/proc/sys/kernel/unprivileged_userns_clone"
        if self.validator.is_safe_path(unprivileged_userns_enabled_path):
            cat_command = f"cat {unprivileged_userns_enabled_path}"
            cat_output = self.executor.run_command(cat_command)
            if cat_output.get("stdout") and cat_output["stdout"].strip() == "1":
                self.exploitable_findings.append({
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
            which_output = self.executor.run_command(which_command)
            if which_output.get("stdout"):
                tool_path = which_output["stdout"].strip()
                self.exploitable_findings.append({
                    "type": "User Namespace Related Tool Found",
                    "description": f"The tool '{tool}' is present at {tool_path}. This tool can be used to create or manage user namespaces, which might be relevant in a privilege escalation scenario.",
                    "file": tool_path,
                    "severity": "Low"
                })

        # Check for specific kernel parameters that might restrict user namespaces (e.g., user.max_user_namespaces)
        max_user_namespaces_path = "/proc/sys/user/max_user_namespaces"
        if self.validator.is_safe_path(max_user_namespaces_path):
            cat_command = f"cat {max_user_namespaces_path}"
            cat_output = self.executor.run_command(cat_command)
            if cat_output.get("stdout"):
                max_namespaces = cat_output["stdout"].strip()
                if int(max_namespaces) > 0:
                    self.exploitable_findings.append({
                        "type": "User Namespace Limit Configured",
                        "description": f"The system allows creation of up to {max_namespaces} user namespaces. While not a direct vulnerability, a high limit could be relevant in certain attack scenarios.",
                        "file": max_user_namespaces_path,
                        "value": max_namespaces,
                        "severity": "Low"
                    })
        return len(self.exploitable_findings) > 0

    def analyze(self) -> Dict[str, Any]:
        self.logger.info("Analyzing collected user namespace findings...")
        if not self.exploitable_findings:
            return {
                "exploitable": False,
                "ai_context": self._generate_ai_context("No user namespace related vulnerabilities found."),
                "recommendations": []
            }

        analysis_results = {
            "exploitable": True,
            "ai_context": self._generate_ai_context(
                f"Identified {len(self.exploitable_findings)} potentially exploitable user namespace issues. Highest severity: {max([f['severity'] for f in self.exploitable_findings], key=self._severity_to_int) if self.exploitable_findings else 'none'}."
            ),
            "recommendations": self._generate_recommendations(self.exploitable_findings)
        }
        return analysis_results

    def recommend(self) -> Dict[str, Any]:
        if not self.exploitable_findings:
            return {"action": "None", "reason": "No user namespace related vulnerabilities found."}
        
        return self._generate_recommendations(self.exploitable_findings)

    def _severity_to_int(self, severity: str) -> int:
        return {"low": 0, "medium": 1, "high": 2, "critical": 3}.get(severity.lower(), -1)

    def exploit(self) -> Dict[str, Any]:
        """Attempt to exploit identified user namespace vulnerabilities"""
        self.logger.info("[UserNamespaces] Attempting to exploit user namespace vulnerabilities...")
        exploitation_results = []

        if not self.exploitable_findings:
            self.logger.info("[UserNamespaces] No exploitable findings to attempt exploitation.")
            return {'exploited': False, 'details': []}

        # Placeholder for actual exploitation logic
        # Exploiting user namespaces often involves complex techniques
        # like unprivileged user namespace creation combined with other kernel vulnerabilities.
        # This would typically involve compiling and running specific C exploits.
        for finding in self.exploitable_findings:
            self.logger.warning(f"[UserNamespaces] No automated exploit available for '{finding.get('type')}'. Manual intervention required.")
            exploitation_results.append({
                'type': finding.get('type'),
                'description': finding.get('description'),
                'success': False,
                'output': "No automated exploit available.",
                'manual_command': "Refer to specific user namespace exploitation techniques and available kernel exploits."
            })

        return {'exploited': False, 'details': exploitation_results}
