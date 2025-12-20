from utils.logger import Logger
from utils.colors import Colors

class Validator:
    def __init__(self, logger: Logger):
        self.logger = logger

    def is_safe_to_execute(self, command: str) -> bool:
        # Implement logic to check if a command is safe to execute
        # This is a placeholder and should be expanded with more robust checks
        # For now, we'll just check for some common dangerous commands
        dangerous_commands = ["rm -rf /", "mkfs", "dd if=/dev/zero", "reboot", "shutdown"]
        for dc in dangerous_commands:
            if dc in command:
                self.logger.warning(f"{Colors.YELLOW}[!] Detected potentially dangerous command: {command}. Skipping execution.{Colors.ENDC}")
                return False
        return True

    def validate_path(self, path: str) -> bool:
        # Implement logic to validate file paths
        # For now, a simple check for absolute paths and existence
        if not path.startswith('/'):
            self.logger.warning(f"{Colors.YELLOW}[!] Invalid path (not absolute): {path}{Colors.ENDC}")
            return False
        # Further checks like os.path.exists can be added if needed, but might require executor
        return True

    def is_safe_path(self, path: str) -> bool:
        return self.validate_path(path)

    def validate_input(self, user_input: str) -> bool:
        # Implement logic to validate user input if any is introduced later
        # For now, a placeholder
        if ';' in user_input or '&' in user_input or '|' in user_input:
            self.logger.warning(f"{Colors.YELLOW}[!] Detected potentially malicious characters in input: {user_input}{Colors.ENDC}")
            return False
        return True
