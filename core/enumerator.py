from utils.helpers import run_command
from utils.logger import Logger
from utils.colors import Colors

class Enumerator:
    def __init__(self, logger: Logger):
        self.logger = logger

    def gather_system_info(self):
        self.logger.info(f"{Colors.BLUE}[*] Gathering system information...{Colors.ENDC}")
        system_info = {}

        # Kernel Version
        kernel_version = run_command(["uname", "-r"])
        if kernel_version and not kernel_version.startswith("Error"):
            system_info['kernel_version'] = kernel_version
            self.logger.debug(f"  Kernel Version: {kernel_version}")
        else:
            self.logger.warning(f"  Could not retrieve kernel version: {kernel_version}")

        # OS Release Info
        os_release = run_command(["cat", "/etc/os-release"])
        if os_release and not os_release.startswith("Error"):
            system_info['os_release'] = os_release.splitlines()
            self.logger.debug(f"  OS Release Info:\n{os_release}")
        else:
            self.logger.warning(f"  Could not retrieve OS release info: {os_release}")

        # Current User
        current_user = run_command(["whoami"])
        if current_user and not current_user.startswith("Error"):
            system_info['current_user'] = current_user
            self.logger.debug(f"  Current User: {current_user}")
        else:
            self.logger.warning(f"  Could not retrieve current user: {current_user}")

        # User ID and Group IDs
        id_output = run_command(["id"])
        if id_output and not id_output.startswith("Error"):
            system_info['id_output'] = id_output
            self.logger.debug(f"  User ID and Groups: {id_output}")
        else:
            self.logger.warning(f"  Could not retrieve user ID and groups: {id_output}")

        # Sudo privileges
        sudo_l_output = run_command(["sudo", "-l"])
        if sudo_l_output and not sudo_l_output.startswith("Error"):
            system_info['sudo_l_output'] = sudo_l_output.splitlines()
            self.logger.debug(f"  Sudo privileges:\n{sudo_l_output}")
        else:
            self.logger.debug(f"  No sudo privileges or command failed: {sudo_l_output}")

        self.logger.info(f"{Colors.BLUE}[*] System information gathering complete.{Colors.ENDC}")
        return system_info
