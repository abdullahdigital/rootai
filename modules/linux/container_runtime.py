from modules.linux.base import Module
from core.executor import Executor
from utils.logger import Logger
from core.validator import Validator
from typing import Dict, Any

class ContainerRuntime(Module):
    def __init__(self, logger: Logger, executor: Executor, validator: Validator, config: Dict[str, Any]):
        super().__init__(logger, executor, validator, config, "ContainerRuntime")
        self.description = "Detects misconfigurations in container runtimes (e.g., Docker) that can lead to privilege escalation."

    def _check_privilege_escalation(self) -> None:
        self.logger.info("Checking for container runtime misconfigurations...")

        # Check for Docker socket exposure
        self.logger.debug("Checking for Docker socket exposure...")
        docker_socket_path = "/var/run/docker.sock"
        if self.validator.is_safe_path(docker_socket_path):
            permissions_command = f"stat -c '%a %U %G' {docker_socket_path}"
            permissions_output = self.executor.execute_command(permissions_command)
            if permissions_output.get("stdout"):
                mode, owner, group = permissions_output["stdout"].strip().split()
                # If the docker.sock is group-writable and the current user is in the docker group, or world-writable
                if (group == "docker" and int(mode[1]) >= 6) or int(mode[2]) >= 6:
                    self.results["potential_vectors"].append({
                        "type": "Docker Socket Exposure",
                        "description": f"The Docker socket {docker_socket_path} has insecure permissions (mode: {mode}, owner: {owner}, group: {group}). A user with access to this socket can gain root privileges on the host.",
                        "file": docker_socket_path,
                        "permissions": mode,
                        "owner": owner,
                        "group": group,
                        "severity": "Critical"
                    })
                    self.logger.critical(f"Insecure Docker socket permissions: {docker_socket_path}")

        # Check if current user is in the docker group
        self.logger.debug("Checking if current user is in the docker group...")
        groups_command = "groups"
        groups_output = self.executor.execute_command(groups_command)
        if groups_output.get("stdout") and "docker" in groups_output["stdout"]:
            self.results["potential_vectors"].append({
                "type": "User in Docker Group",
                "description": "The current user is a member of the 'docker' group. This allows the user to run Docker commands, which can be used to gain root privileges on the host system.",
                "severity": "Critical"
            })
            self.logger.critical("Current user is in the 'docker' group.")

        self.logger.info("Container runtime misconfiguration check completed.")
