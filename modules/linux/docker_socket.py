from modules.linux.base import Module
from utils.logger import Logger
from core.executor import Executor
from core.validator import Validator
from typing import Dict, Any
import os

class DockerSocket(Module):
    def __init__(self, logger: Logger, executor: Executor, validator: Validator, config: Dict[str, Any], module_name: str, technique_id: int):
        super().__init__(logger, executor, validator, config, module_name, technique_id, "Detects misconfigurations related to Docker socket permissions that can lead to privilege escalation.")


    def check(self) -> bool:
        self.logger.info("Running Docker Socket check...")
        self.exploitable_findings = []
        docker_socket_path = "/var/run/docker.sock"

        if not self.validator.validate_path(docker_socket_path):
            self.logger.info(f"Docker socket not found at {docker_socket_path}.")
            return False

        try:
            socket_stat = os.stat(docker_socket_path)
            # Check if the socket is world-writable (0o002 for others-write)
            if bool(socket_stat.st_mode & 0o002):
                self.logger.warning(f"Docker socket {docker_socket_path} is world-writable. This is a critical security misconfiguration.")
                self.exploitable_findings.append({
                    "type": "Docker Socket - World Writable",
                    "description": f"The Docker socket at {docker_socket_path} is world-writable, allowing any user to control the Docker daemon.",
                    "severity": "Critical",
                    "file": docker_socket_path
                })
            
            # Check if socket allows access by others (not owner or group)
            if bool(socket_stat.st_mode & 0o004) or bool(socket_stat.st_mode & 0o001): # Read or execute for others
                self.logger.warning(f"Docker socket {docker_socket_path} has excessive permissions for 'others'.")
                self.exploitable_findings.append({
                    "type": "Docker Socket - Excessive Permissions",
                    "description": f"The Docker socket at {docker_socket_path} has read or execute permissions for 'others', which could lead to unauthorized access.",
                    "severity": "High",
                    "file": docker_socket_path
                })

        except Exception as e:
            self.logger.error(f"Error checking Docker socket permissions: {e}")
            return False
        
        return len(self.exploitable_findings) > 0

    def analyze(self) -> Dict[str, Any]:
        if not self.exploitable_findings:
            return {'exploitable': [], 'ai_context': 'No Docker socket misconfigurations found.'}
        
        ai_context = self._generate_ai_context(self.exploitable_findings)
        
        return {
            'exploitable': self.exploitable_findings,
            'ai_context': ai_context
        }

    def recommend(self) -> Dict[str, Any]:
        if not self.exploitable_findings:
            return {"action": "None", "reason": "No Docker socket misconfigurations found."}
        
        return self._generate_recommendations(self.exploitable_findings)
