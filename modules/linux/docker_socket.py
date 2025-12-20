from modules.linux.base import Module
from utils.logger import Logger
from core.executor import Executor
from core.validator import Validator
from typing import Dict, Any
import os

class DockerSocket(Module):
    def __init__(self, logger: Logger, executor: Executor, validator: Validator, config: Dict[str, Any]):
        super().__init__(logger, executor, validator, config, "DockerSocket", 1003, "Detects misconfigurations related to Docker socket permissions that can lead to privilege escalation.")
        self.name = "Docker Socket Check"
        self.docker_socket_path = "/var/run/docker.sock"

    def check(self) -> bool:
        self.logger.info(f"Running {self.name} check...")
        
        if not os.path.exists(self.docker_socket_path):
            self.logger.info(f"Docker socket not found at {self.docker_socket_path}.")
            return False

        # Check permissions of the Docker socket
        try:
            socket_stat = os.stat(self.docker_socket_path)
            # Check if the socket is world-writable (0o002 for others-write)
            if bool(socket_stat.st_mode & 0o002):
                self.logger.warning(f"Docker socket {self.docker_socket_path} is world-writable. This is a critical security misconfiguration.")
                self.results["potential_vectors"].append({
                    "type": "Docker Socket - World Writable",
                    "description": f"The Docker socket at {self.docker_socket_path} is world-writable, allowing any user to control the Docker daemon.",
                    "severity": "Critical",
                    "file": self.docker_socket_path
                })
            
            # Check if the current user is in the 'docker' group
            # This check is more for informational purposes as being in the docker group is expected for docker users
            # However, if a non-privileged user is unexpectedly in the docker group, it's a finding.
            # For now, we'll focus on direct socket permissions.
            
            # Check group ownership and permissions
            import grp
            docker_group_id = None
            try:
                docker_group_id = grp.getgrnam('docker').gr_gid
            except KeyError:
                self.logger.debug("Docker group not found on the system.")

            if docker_group_id is not None and socket_stat.st_gid == docker_group_id:
                self.logger.debug(f"Docker socket owned by docker group (GID: {docker_group_id}).")
                # Further checks could involve verifying members of the docker group
            else:
                self.logger.warning(f"Docker socket is not owned by the 'docker' group or 'docker' group does not exist. Current GID: {socket_stat.st_gid}")

            # Check if socket allows access by others (not owner or group)
            # This is covered by world-writable check, but can be more specific
            if bool(socket_stat.st_mode & 0o004) or bool(socket_stat.st_mode & 0o001): # Read or execute for others
                self.logger.warning(f"Docker socket {self.docker_socket_path} has excessive permissions for 'others'.")
                self.results["potential_vectors"].append({
                    "type": "Docker Socket - Excessive Permissions",
                    "description": f"The Docker socket at {self.docker_socket_path} has read or execute permissions for 'others', which could lead to unauthorized access.",
                    "severity": "High",
                    "file": self.docker_socket_path
                })

        except Exception as e:
            self.logger.error(f"Error checking Docker socket permissions: {e}")
            return False
        
        return len(self.results.get("potential_vectors", [])) > 0

    def analyze(self) -> Dict[str, Any]:
        if not self.results.get("potential_vectors"):
            return {'exploitable': []}
        
        exploitable_findings = []
        for vector in self.results["potential_vectors"]:
            exploitable_findings.append({
                'type': vector['type'],
                'description': vector['description'],
                'severity': vector['severity'],
                'file': vector['file']
            })
        
        return {
            'exploitable': exploitable_findings,
            'ai_context': f"Found {len(exploitable_findings)} potential Docker socket privilege escalation vectors."
        }

    def recommend(self, findings: Dict[str, Any]) -> str:
        """
        Provide recommendations for mitigating risks found by this module.
        """
        if not findings or not findings.get("exploitable"):
            return "No specific recommendations. Docker socket appears secure or not found."

        recommendations = ["To mitigate risks associated with the Docker socket:"]
        for finding in findings["exploitable"]:
            if finding['type'] == "Docker Socket - World Writable":
                recommendations.append(f"- Restrict permissions on {finding['file']} to only allow access by the 'root' user and the 'docker' group. Use `sudo chmod 660 {finding['file']}`.")
            elif finding['type'] == "Docker Socket - User in Docker Group":
                recommendations.append(f"- Review users in the 'docker' group. Only trusted users who require Docker access should be part of this group. Consider removing unnecessary users from the 'docker' group using `sudo gpasswd -d <username> docker`.")
            recommendations.append("- Ensure Docker is configured to run with the principle of least privilege.")
            recommendations.append("- Regularly audit Docker daemon configuration and user access.")
        
        return "\n".join(recommendations)

        self.results["findings"].append(f"Docker socket found at {self.docker_socket_path}.")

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
                return True
            
            # Check if current user is in the docker group (or other group with access)
            command_groups = "id -Gn"
            groups_output = self.executor.run_command(command_groups)
            if groups_output.get("stdout"):
                current_user_groups = groups_output["stdout"].strip().split()
                
                group_name_cmd = f"getent group {group_gid} | cut -d: -f1"
                group_name_output = self.executor.run_command(group_name_cmd)
                group_name = group_name_output["stdout"].strip() if group_name_output.get("stdout") else str(group_gid)

                if group_name in current_user_groups:
                    self.results["potential_vectors"].append({
                        "type": "Docker Socket - User in Docker Group",
                        "description": f"The current user is part of the '{group_name}' group, which has access to the Docker socket at {self.docker_socket_path}. This allows the user to run containers with root privileges on the host.",
                        "file": self.docker_socket_path,
                        "severity": "Critical"
                    })
                    return True

        except Exception as e:
            self.logger.error(f"Error checking Docker socket permissions: {e}")
            self.results["findings"].append(f"Error checking Docker socket: {e}")
        
        return False
