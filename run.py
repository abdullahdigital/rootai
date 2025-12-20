import os
import yaml
from dotenv import load_dotenv
from utils.logger import Logger
from core.executor import Executor
from core.validator import Validator
from core.enumerator import Enumerator
from ai.advisor import AIAgent
from core.reporter import Reporter
from core.scanner import Scanner
from utils.colors import Colors

def main():
    load_dotenv() # Load environment variables from .env file
    # Load configuration
    config_path = os.path.join(os.path.dirname(__file__), "config.yaml")
    with open(config_path, 'r') as f:
        config = yaml.safe_load(f)

    logger = Logger(verbosity=config.get("verbosity", "INFO"))
    logger.info(f"{Colors.BLUE}RootAI Framework Initializing...{Colors.ENDC}")

    executor = Executor(logger, config.get("safe_mode", True))
    validator = Validator(logger)
    enumerator = Enumerator(logger, executor, validator)
    ai_agent = AIAgent(logger, config)
    reporter = Reporter(logger)

    scanner = Scanner(logger, executor, validator, enumerator, ai_agent, reporter, config)
    scanner.run_scan()

    logger.info(f"{Colors.BLUE}RootAI Framework Finished.{Colors.ENDC}")

if __name__ == "__main__":
    main()
