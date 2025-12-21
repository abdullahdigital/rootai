from utils.logger import Logger
from utils.colors import Colors
from typing import Dict, Any

class Reporter:
    def __init__(self, logger: Logger):
        self.logger = logger
        self.enumeration_results = {}
        self.potential_vectors = []
        self.ai_decision = {}

    def add_enumeration_results(self, results: dict):
        self.enumeration_results = results

    def add_potential_vector(self, vector: dict):
        self.potential_vectors.append(vector)

    def add_ai_decision(self, decision: dict):
        self.ai_decision = decision

    def generate_report(self, all_findings: Dict[str, Any], ai_decision: Dict[str, Any]):
        self.ai_decision = ai_decision
        self.potential_vectors = []
        for module_name, findings in all_findings.items():
            if findings and findings.get("exploitable_findings"):
                for vector in findings["exploitable_findings"]:
                    self.potential_vectors.append({
                        "name": module_name,
                        "check_results": findings.get("analysis", {}).get("ai_context", "No specific check results available."),
                        "analysis": findings.get("analysis", {}).get("ai_context", "No specific analysis available."),
                        "recommendation": "\n".join(findings.get("recommendation", ["No specific recommendations available."]))
                    })
        self.logger.info(f"\n{Colors.BLUE}========================================{Colors.ENDC}")
        self.logger.info(f"{Colors.BLUE}        RootAI Scan Report{Colors.ENDC}")
        self.logger.info(f"{Colors.BLUE}========================================{Colors.ENDC}")

        self.logger.info(f"\n{Colors.BOLD}--- System Information ---{Colors.ENDC}")
        for key, value in self.enumeration_results.items():
            if isinstance(value, list):
                self.logger.info(f"{Colors.CYAN}{key.replace('_', ' ').title()}:{Colors.ENDC}")
                for item in value:
                    self.logger.info(f"  - {item}")
            else:
                self.logger.info(f"{Colors.CYAN}{key.replace('_', ' ').title()}: {Colors.ENDC}{value}")

        self.logger.info(f"\n{Colors.BOLD}--- Potential Privilege Escalation Vectors ---{Colors.ENDC}")
        if not self.potential_vectors:
            self.logger.info("No potential vectors identified.")
        for vector in self.potential_vectors:
            self.logger.info(f"\n{Colors.GREEN}[+] Technique: {vector['name'].replace('_', ' ').title()}{Colors.ENDC}")
            self.logger.info(f"  {Colors.CYAN}Check Results:{Colors.ENDC}")
            for line in str(vector['check_results']).splitlines():
                self.logger.info(f"    {line}")
            self.logger.info(f"  {Colors.CYAN}Analysis:{Colors.ENDC}")
            for line in str(vector['analysis']).splitlines():
                self.logger.info(f"    {line}")
            self.logger.info(f"  {Colors.CYAN}Recommendation:{Colors.ENDC}")
            for line in str(vector['recommendation']).splitlines():
                self.logger.info(f"    {line}")

        self.logger.info(f"\n{Colors.BOLD}--- AI Advisor Decision ---{Colors.ENDC}")
        if self.ai_decision:
            self.logger.ai_message(f"Summary: {self.ai_decision.get('summary', 'N/A')}")
            self.logger.ai_message("Steps:")
            for step in self.ai_decision.get('steps', []):
                self.logger.ai_message(f"  - {step}")
        else:
            self.logger.info("AI Advisor was not consulted or provided no decision.")

        self.logger.info(f"\n{Colors.BLUE}========================================{Colors.ENDC}")
        self.logger.info(f"{Colors.BLUE}        Report End{Colors.ENDC}")
        self.logger.info(f"{Colors.BLUE}========================================{Colors.ENDC}")
