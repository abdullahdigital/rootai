import subprocess
import os
from utils.logger import Logger
from utils.colors import Colors

class Executor:
    def __init__(self, logger: Logger, safe_mode: bool = True):
        self.logger = logger
        self.safe_mode = safe_mode

    def run_command(self, command, shell=False, check=False, capture_output=True, text=True, sudo=False):
        if sudo and not self.safe_mode:
            command_prefix = ["sudo", "-n"]
            if isinstance(command, list):
                command = command_prefix + command
            else:
                command = " ".join(command_prefix) + " " + command
            self.logger.warning(f"{Colors.YELLOW}[!] Executing command with sudo (safe_mode is OFF): {command}{Colors.ENDC}")
        elif sudo and self.safe_mode:
            self.logger.warning(f"{Colors.YELLOW}[-] Skipping sudo command in safe mode: {command}{Colors.ENDC}")
            return ""

        self.logger.debug(f"{Colors.GRAY}[DEBUG] Running command: {command}{Colors.ENDC}")
        try:
            result = subprocess.run(command, shell=shell, check=check, capture_output=capture_output, text=text, timeout=10)
            return {"stdout": result.stdout.strip(), "stderr": result.stderr.strip(), "returncode": result.returncode}
        except subprocess.CalledProcessError as e:
            self.logger.error(f"{Colors.RED}[ERROR] Command failed: {command}\n{e.stderr.strip()}{Colors.ENDC}")
            return {"stdout": "", "stderr": e.stderr.strip(), "returncode": e.returncode}
        except FileNotFoundError:
            error_msg = f"Command not found: {command[0] if isinstance(command, list) else command.split()[0]}"
            self.logger.error(f"{Colors.RED}[ERROR] {error_msg}{Colors.ENDC}")
            return {"stdout": "", "stderr": error_msg, "returncode": 127} # 127 is common exit code for command not found
        except subprocess.TimeoutExpired:
            error_msg = f"Command timed out after 10 seconds: {command}"
            self.logger.error(f"{Colors.RED}[ERROR] {error_msg}{Colors.ENDC}")
            return {"stdout": "", "stderr": error_msg, "returncode": 124} # 124 is common exit code for timeout
        except Exception as e:
            error_msg = f"An unexpected error occurred while running command {command}: {e}"
            self.logger.error(f"{Colors.RED}[ERROR] {error_msg}{Colors.ENDC}")
            return {"stdout": "", "stderr": error_msg, "returncode": 1}

    def is_dir(self, path: str) -> bool:
        return os.path.isdir(path)
