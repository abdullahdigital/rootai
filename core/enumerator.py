
from utils.logger import Logger
from core.executor import Executor
from core.validator import Validator
from utils.colors import Colors

class Enumerator:
    def __init__(self, logger: Logger, executor: Executor, validator: Validator):
        self.logger = logger
        self.executor = executor
        self.validator = validator

    def gather_system_info(self):
        self.logger.info(f"{Colors.BLUE}[*] Gathering system information...{Colors.ENDC}")
        system_info = {}

        # Kernel Version
        kernel_version_result = self.executor.run_command(["uname", "-r"])
        if kernel_version_result.get("stdout"):
            kernel_version = kernel_version_result["stdout"].strip()
            system_info['kernel_version'] = kernel_version
            self.logger.debug(f"  Kernel Version: {kernel_version}")
        else:
            self.logger.warning(f'  Could not retrieve kernel version: {kernel_version_result.get("stderr", "No output")}')

        # OS Release Info
        os_release_result = self.executor.run_command(["cat", "/etc/os-release"])
        if os_release_result.get("stdout"):
            os_release = os_release_result["stdout"].strip()
            system_info['os_release'] = os_release.splitlines()
            self.logger.debug(f"  OS Release Info:\n{os_release}")
        else:
            self.logger.warning(f'  Could not retrieve OS release info: {os_release_result.get("stderr", "No output")}')

        # Current User
        current_user_result = self.executor.run_command(["whoami"])
        if current_user_result.get("stdout"):
            current_user = current_user_result["stdout"].strip()
            system_info['current_user'] = current_user
            self.logger.debug(f"  Current User: {current_user}")
        else:
            self.logger.warning(f'  Could not retrieve current user: {current_user_result.get("stderr", "No output")}')

        # User ID and Group IDs
        id_output_result = self.executor.run_command(["id"])
        if id_output_result.get("stdout"):
            id_output = id_output_result["stdout"].strip()
            system_info['id_output'] = id_output
            self.logger.debug(f"  User ID and Groups: {id_output}")
        else:
            self.logger.warning(f'  Could not retrieve user ID and groups: {id_output_result.get("stderr", "No output")}')

        # Sudo privileges
        sudo_l_output_result = self.executor.run_command(["sudo", "-l"])
        if sudo_l_output_result.get("stdout"):
            sudo_l_output = sudo_l_output_result["stdout"].strip()
            system_info['sudo_l_output'] = sudo_l_output.splitlines()
            self.logger.debug(f"  Sudo privileges:\n{sudo_l_output}")
        else:
            self.logger.debug(f'  No sudo privileges or command failed: {sudo_l_output_result.get("stderr", "No output")}')

        self.logger.info(f"{Colors.BLUE}[*] System information gathering complete.{Colors.ENDC}")
        return system_info
