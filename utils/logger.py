import logging
from utils.colors import Colors

class Logger:
    def __init__(self, verbosity='INFO'):
        self.logger = logging.getLogger('RootAI')
        self.logger.setLevel(self._get_log_level(verbosity))

        if not self.logger.handlers:
            ch = logging.StreamHandler()
            ch.setFormatter(CustomFormatter())
            self.logger.addHandler(ch)

    def _get_log_level(self, verbosity):
        levels = {
            'DEBUG': logging.DEBUG,
            'INFO': logging.INFO,
            'WARNING': logging.WARNING,
            'ERROR': logging.ERROR,
            'CRITICAL': logging.CRITICAL,
        }
        return levels.get(verbosity.upper(), logging.INFO)

    def debug(self, message):
        self.logger.debug(f"{Colors.GRAY}{message}{Colors.ENDC}")

    def info(self, message):
        self.logger.info(f"{Colors.INFO} {message}{Colors.ENDC}")

    def warning(self, message):
        self.logger.warning(f"{Colors.WARN} {message}{Colors.ENDC}")

    def error(self, message):
        self.logger.error(f"{Colors.FAIL} {message}{Colors.ENDC}")

    def critical(self, message):
        self.logger.critical(f"{Colors.FAIL}{Colors.BOLD} {message}{Colors.ENDC}")

    def success(self, message):
        self.logger.info(f"{Colors.PLUS} {message}{Colors.ENDC}")

    def ai_message(self, message):
        self.logger.info(f"{Colors.AI} {message}{Colors.ENDC}")

class CustomFormatter(logging.Formatter):
    FORMATS = {
        logging.DEBUG: "%(levelname)s: %(message)s",
        logging.INFO: "%(message)s",
        logging.WARNING: "%(message)s",
        logging.ERROR: "%(message)s",
        logging.CRITICAL: "%(message)s",
    }

    def format(self, record):
        log_fmt = self.FORMATS.get(record.levelno)
        formatter = logging.Formatter(log_fmt)
        return formatter.format(record)
