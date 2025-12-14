from modules.linux.base import Module
from utils.logger import Logger
from core.executor import Executor
from core.validator import Validator
from typing import Dict, Any

class GTFOBins(Module):
    def __init__(self, logger: Logger, executor: Executor, validator: Validator, config: Dict[str, Any]):
        super().__init__(logger, executor, validator, config)
        self.name = "GTFOBins Check"
        # A list of common binaries found in GTFOBins that can be abused for privilege escalation
        self.gtfobins_list = [
            "awk", "bash", "busybox", "cat", "chmod", "cp", "curl", "dash", "diff",
            "docker", "ed", "env", "find", "flock", "gdb", "git", "less", "ln",
            "make", "more", "mount", "mv", "nano", "nc", "nice", "nl", "nmap",
            "openssl", "perl", "php", "python", "readelf", "rsync", "ruby", "sed",
            "setarch", "sh", "socat", "sort", "ssh", "strace", "sudo", "systemctl",
            "tar", "taskset", "time", "unzip", "vi", "vim", "wget", "xxd", "zip",
            "zsh"
        ]

    def run(self) -> Dict[str, Any]:
        self.logger.info(f"Running {self.name}...")
        self._check_privilege_escalation()
        self.logger.success(f"{self.name} finished.")
        return self.results

    def _check_privilege_escalation(self) -> None:
        found_gtfobins = []
        for binary in self.gtfobins_list:
            command = f"which {binary}"
            output = self.executor.execute_command(command)
            if output.get("stdout"):
                path = output["stdout"].strip()
                if path:
                    found_gtfobins.append(path)
                    self.results["findings"].append(f"GTFOBin found: {path}")
                    self.results["potential_vectors"].append({
                        "type": "GTFOBin - Potential Privilege Escalation",
                        "description": f"The binary '{binary}' is present at {path} and is listed on GTFOBins. This binary can often be abused for privilege escalation. Refer to GTFOBins for specific exploitation techniques.",
                        "file": path,
                        "severity": "High"
                    })
        
        if not found_gtfobins:
            self.logger.info("No GTFOBins binaries found on the system.")
        else:
            self.logger.info(f"Found {len(found_gtfobins)} potential GTFOBins binaries.")
