from modules.linux.base import LinuxModule
from core.executor import Executor
from utils.logger import Logger
from core.validator import Validator
from typing import Dict, Any, List
import os

class SUIDShellWrappers(LinuxModule):
    def __init__(self, logger: Logger, executor: Executor, validator: Validator, config: Dict[str, Any], module_name: str, technique_id: int):
        super().__init__(
            logger=logger,
            executor=executor,
            validator=validator,
            config=config,
            module_name=module_name,
            technique_id=technique_id,
            description="Detects SUID shell wrappers that can be abused for privilege escalation."
        )
        self.exploitable_findings: List[Dict[str, Any]] = []

        self.common_shell_wrappers = [
            "/usr/bin/sudo",
            "/usr/bin/pkexec",
            "/usr/bin/su",
            "/usr/bin/passwd",
            "/usr/bin/chfn",
            "/usr/bin/chsh",
            "/usr/bin/newgrp",
            "/usr/bin/mount",
            "/usr/bin/umount",
            "/usr/bin/gpasswd",
            "/usr/bin/at",
            "/usr/bin/crontab",
            "/usr/bin/screen",
            "/usr/bin/tmux",
            "/usr/bin/find", # Often abused with -exec
            "/usr/bin/less", # Can be used to read files as root
            "/usr/bin/more", # Can be used to read files as root
            "/usr/bin/nano", # Can be used to edit files as root
            "/usr/bin/vi",   # Can be used to edit files as root
            "/usr/bin/vim",  # Can be used to edit files as root
            "/usr/bin/cp",   # Can be used to copy files as root
            "/usr/bin/mv",   # Can be used to move files as root
            "/usr/bin/dd",   # Can be used to write to devices as root
            "/usr/bin/tar",  # Can be used to extract files as root
            "/usr/bin/zip",  # Can be used to create/extract archives as root
            "/usr/bin/unzip",# Can be used to extract archives as root
            "/usr/bin/awk",  # Can be used for command execution
            "/usr/bin/bash", # Direct shell access
            "/usr/bin/dash", # Direct shell access
            "/usr/bin/sh",   # Direct shell access
            "/usr/bin/zsh",  # Direct shell access
            "/usr/bin/csh",  # Direct shell access
            "/usr/bin/ksh"   # Direct shell access
        ]

    def check(self) -> bool:
        self.logger.info("Scanning for SUID shell wrappers...")
        found_any = False

        # Find all SUID binaries
        find_suid_command = "find / -perm -4000 -type f -print 2>/dev/null"
        suid_output = self.executor.run_command(find_suid_command)

        if suid_output.get("stdout"):
            suid_binaries = suid_output["stdout"].strip().splitlines()
            for binary in suid_binaries:
                if self.validator.is_safe_path(binary):
                    # Check if the SUID binary is a known shell wrapper or a script
                    if binary in self.common_shell_wrappers:
                        self.exploitable_findings.append(
                                {
                                    "type": "SUID Shell Wrapper - Known Binary",
                                    "description": f"Known SUID shell wrapper found: {binary}. These binaries are often targets for privilege escalation due to their nature.",
                                    "file": binary,
                                    "severity": "high",
                                }
                            )
                        found_any = True
                    else:
                        # Determine file type more robustly
                        file_type_command = f"file -b {binary}"
                        file_type_output = self.executor.run_command(file_type_command)
                        file_type_str = file_type_output.get("stdout", "").strip().lower()

                        if "script" in file_type_str or "executable" in file_type_str:
                            # Check for common script interpreters or known dangerous binaries not in common_shell_wrappers
                            if any(interpreter in file_type_str for interpreter in ["perl", "python", "ruby", "bash", "sh", "dash", "zsh", "ksh"]):
                                self.exploitable_findings.append(
                                    {
                                        "type": "SUID Script/Interpreter",
                                        "description": f"SUID script or interpreter found: {binary} ({file_type_str}). These can be highly dangerous if not properly secured.",
                                        "file": binary,
                                        "severity": "critical",
                                    }
                                )
                                found_any = True
                            elif "elf" in file_type_str and "executable" in file_type_str:
                                # It's an SUID executable, but not in our common list. Still potentially dangerous.
                                self.exploitable_findings.append(
                                    {
                                        "type": "SUID Executable - Uncommon",
                                        "description": f"Uncommon SUID executable found: {binary} ({file_type_str}). Investigate its purpose and potential for abuse.",
                                        "file": binary,
                                        "severity": "medium",
                                    }
                                )
                                found_any = True

        return len(self.exploitable_findings) > 0

    def analyze(self) -> Dict[str, Any]:
        self.logger.info("Analyzing collected SUID shell wrapper findings...")
        analysis_results = {
            "exploitable": False,
            "ai_context": "",
            "recommendations": []
        }

        if not self.exploitable_findings:
            analysis_results["ai_context"] = self._generate_ai_context(
                "No SUID shell wrappers found that are immediately exploitable."
            )
            return analysis_results

        analysis_results["exploitable"] = bool(self.exploitable_findings)
        analysis_results["ai_context"] = self._generate_ai_context(
            f"Identified {len(self.exploitable_findings)} potentially exploitable SUID shell wrapper issues. "
            f"Highest severity: {max([f['severity'] for f in self.exploitable_findings], key=self._severity_to_int) if self.exploitable_findings else 'none'}."
        )
        analysis_results["recommendations"] = self._generate_recommendations(self.exploitable_findings)
        return analysis_results

    def recommend(self) -> Dict[str, Any]:
        return self._generate_recommendations(self.exploitable_findings)
