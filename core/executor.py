import subprocess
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
            if result.returncode != 0:
                self.logger.error(f"{Colors.RED}[ERROR] Command failed with exit code {result.returncode}: {command}\n{result.stderr.strip()}{Colors.ENDC}")
                return f"Error: {result.stderr.strip()}"
            return result.stdout.strip() if capture_output else ""
        except subprocess.CalledProcessError as e:
            self.logger.error(f"{Colors.RED}[ERROR] Command failed: {command}\n{e.stderr.strip()}{Colors.ENDC}")
            return f"Error: {e.stderr.strip()}"
        except FileNotFoundError:
            self.logger.error(f"{Colors.RED}[ERROR] Command not found: {command[0] if isinstance(command, list) else command.split()[0]}{Colors.ENDC}")
            return f"Error: Command not found: {command[0] if isinstance(command, list) else command.split()[0]}"
        except subprocess.TimeoutExpired:
            self.logger.error(f"{Colors.RED}[ERROR] Command timed out after 10 seconds: {command}{Colors.ENDC}")
            return "Error: Command timed out"
        except Exception as e:
            self.logger.error(f"{Colors.RED}[ERROR] An unexpected error occurred while running command {command}: {e}{Colors.ENDC}")
            return f"Error: {e}"
