from modules.linux.base import Module
from utils.logger import Logger
from core.executor import Executor
from core.validator import Validator
from typing import Dict, Any
import os

class DockerSocket(Module):
    def __init__(self, logger: Logger, executor: Executor, validator: Validator, config: Dict[str, Any]):
        super().__init__(logger, executor, validator, config)
        self.name = "Docker Socket Check"
        self.docker_socket_path = "/var/run/docker.sock"

    def run(self) -> Dict[str, Any]:
        self.logger.info(f"Running {self.name}...")
        self._check_privilege_escalation()
        self.logger.success(f"{self.name} finished.")
        return self.results

    def _check_privilege_escalation(self) -> None:
        if not os.path.exists(self.docker_socket_path):
            self.logger.info(f"Docker socket not found at {self.docker_socket_path}.")
            return

        self.results["findings"].append(f"Docker socket found at {self.docker_socket_path}.")

        # Check permissions of the Docker socket
        try:
            stat_info = os.stat(self.docker_socket_path)
            permissions = oct(stat_info.st_mode & 0o777)
            owner_uid = stat_info.st_uid
            group_gid = stat_info.st_gid

            self.results["findings"].append(f"Permissions: {permissions}, Owner UID: {owner_uid}, Group GID: {group_gid}")

            # Check if world-writable (0o002 bit set for others write)
            if (stat_info.st_mode & 0o002) == 0o002:
                self.results["potential_vectors"].append({
                    "type": "Docker Socket - World Writable",
                    "description": f"The Docker socket at {self.docker_socket_path} is world-writable. Any user can interact with the Docker daemon, effectively gaining root privileges.",
                    "file": self.docker_socket_path,
                    "severity": "Critical"
                })
            
            # Check if current user is in the docker group (or other group with access)
            # This requires executing 'id -Gn' and checking if group_gid is in the output
            command_groups = "id -Gn"
            groups_output = self.executor.execute_command(command_groups)
            if groups_output.get("stdout"):
                current_user_groups = groups_output["stdout"].strip().split()
                
                # Get group name from GID
                group_name_cmd = f"getent group {group_gid} | cut -d: -f1"
                group_name_output = self.executor.execute_command(group_name_cmd)
                group_name = group_name_output["stdout"].strip() if group_name_output.get("stdout") else str(group_gid)

                if group_name in current_user_groups:
                    self.results["potential_vectors"].append({
                        "type": "Docker Socket - User in Docker Group",
                        "description": f"The current user is part of the '{group_name}' group, which has access to the Docker socket at {self.docker_socket_path}. This allows the user to run containers with root privileges on the host.",
                        "file": self.docker_socket_path,
                        "severity": "Critical"
                    })

        except Exception as e:
            self.logger.error(f"Error checking Docker socket permissions: {e}")
            self.results["findings"].append(f"Error checking Docker socket: {e}")
