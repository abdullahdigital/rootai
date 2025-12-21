import subprocess
import os
import shlex
from utils.logger import Logger
from utils.colors import Colors

class Executor:
    def __init__(self, logger: Logger, safe_mode: bool = True):
        self.logger = logger
        self.safe_mode = safe_mode

    def run_command(self, command, shell=False, check=False, capture_output=True, text=True, sudo=False, timeout=10):
        # Convert string commands to list if shell=False
        original_command = command
        if not shell and isinstance(command, str):
            # Use shlex.split to properly handle quoted arguments
            command = shlex.split(command)
        
        if sudo and not self.safe_mode:
            command_prefix = ["sudo", "-n"]
            if isinstance(command, list):
                command = command_prefix + command
            else:
                command = " ".join(command_prefix) + " " + command
            self.logger.warning(f"{Colors.YELLOW}[!] Executing command with sudo (safe_mode is OFF): {command}{Colors.ENDC}")
        elif sudo and self.safe_mode:
            self.logger.warning(f"{Colors.YELLOW}[-] Skipping sudo command in safe mode: {original_command}{Colors.ENDC}")
            return {"stdout": "", "stderr": "Safe mode enabled", "returncode": 0}

        self.logger.debug(f"{Colors.GRAY}[DEBUG] Running command: {command}{Colors.ENDC}")

        # Create a copy of the current environment variables
        env = os.environ.copy()

        # Ensure PATH is explicitly set and includes common system binary directories
        current_path = env.get("PATH", "")
        common_system_paths = [
            "/usr/local/sbin",
            "/usr/local/bin", 
            "/usr/sbin",
            "/usr/bin",
            "/sbin",
            "/bin"
        ]

        # Add common system paths to the beginning of the PATH if they are not already present
        for p in common_system_paths:
            if p not in current_path.split(os.pathsep):
                current_path = f"{p}{os.pathsep}{current_path}"
        env["PATH"] = current_path

        try:
            result = subprocess.run(
                command, 
                shell=shell, 
                check=check, 
                capture_output=capture_output, 
                text=text, 
                timeout=timeout, 
                env=env
            )
            self.logger.debug(f"Command executed: {command}")
            self.logger.debug(f"Stdout: {result.stdout}")
            self.logger.debug(f"Stderr: {result.stderr}")
            return {
                "stdout": result.stdout.strip(), 
                "stderr": result.stderr.strip(), 
                "returncode": result.returncode
            }
        except subprocess.CalledProcessError as e:
            self.logger.error(f"{Colors.RED}[ERROR] Command failed: {command}\n{e.stderr.strip()}{Colors.ENDC}")
            return {"stdout": "", "stderr": e.stderr.strip(), "returncode": e.returncode}
        except FileNotFoundError:
            # Extract command name for error message
            if isinstance(command, list):
                cmd_name = command[0]
            else:
                cmd_name = command.split()[0] if command else "unknown"
            error_msg = f"Command not found: {cmd_name}. PATH used: {env['PATH']}"
            self.logger.error(f"{Colors.RED}[ERROR] {error_msg}{Colors.ENDC}")
            return {"stdout": "", "stderr": error_msg, "returncode": 127}
        except subprocess.TimeoutExpired:
            error_msg = f"Command timed out after {timeout} seconds: {command}"
            self.logger.error(f"{Colors.RED}[ERROR] {error_msg}{Colors.ENDC}")
            return {"stdout": "", "stderr": error_msg, "returncode": 124}
        except Exception as e:
            error_msg = f"An unexpected error occurred while running command {command}: {e}"
            self.logger.error(f"{Colors.RED}[ERROR] {error_msg}{Colors.ENDC}")
            return {"stdout": "", "stderr": error_msg, "returncode": 1}

    def is_dir(self, path: str) -> bool:
        return os.path.isdir(path)