from modules.linux.base import Module
from core.executor import Executor
from utils.logger import Logger
from core.validator import Validator
from typing import Dict, Any

class SUIDEditors(Module):
    def __init__(self, logger: Logger, executor: Executor, validator: Validator, config: Dict[str, Any]):
        super().__init__(logger, executor, validator, config, "SUIDEditors")
        self.description = "Detects SUID/SGID text editors that can be abused for privilege escalation."
        self.common_editors = [
            "/usr/bin/vim",
            "/usr/bin/vi",
            "/usr/bin/nano",
            "/usr/bin/emacs",
            "/usr/bin/pico",
            "/usr/bin/ed"
        ]

    def _check_privilege_escalation(self) -> None:
        self.logger.info("Scanning for SUID/SGID text editors...")

        for editor_path in self.common_editors:
            if self.validator.is_safe_path(editor_path):
                # Check if the editor exists and has SUID/SGID bit set
                find_command = f"find {editor_path} -perm /u=s,g=s -type f 2>/dev/null"
                find_output = self.executor.execute_command(find_command)

                if find_output.get("stdout"):
                    self.results["potential_vectors"].append({
                        "type": "SUID/SGID Text Editor",
                        "description": f"Text editor {editor_path} has SUID/SGID bit set. This can be abused to execute commands with elevated privileges, typically by spawning a shell from within the editor.",
                        "file": editor_path,
                        "severity": "Critical"
                    })
                    self.logger.critical(f"SUID/SGID text editor found: {editor_path}")

        self.logger.info("SUID/SGID text editor scan completed.")
