from abc import ABC, abstractmethod
from typing import List, Dict, Any
from utils.logger import Logger
from core.executor import Executor
from core.validator import Validator

class Module(ABC):
    def __init__(self, logger: Logger, executor: Executor, validator: Validator, config: Dict[str, Any], module_name: str, technique_id: int, description: str):
        self.logger = logger
        self.executor = executor
        self.validator = validator
        self.config = config
        self.module_name = module_name
        self.technique_id = technique_id
        self.description = description
        self.findings: List[Dict[str, Any]] = []
        self.exploitable_findings: List[Dict[str, Any]] = []

    @abstractmethod
    def check(self) -> bool:
        pass

    @abstractmethod
    def analyze(self) -> Dict[str, Any]:
        pass

    @abstractmethod
    def recommend(self) -> Dict[str, Any]:
        pass

    def run(self) -> Dict[str, Any]:
        self.logger.info(f"Running {self.module_name} module (Technique ID: {self.technique_id})...")
        if self.check():
            analysis_results = self.analyze()

            # Ensure self.exploitable_findings is correctly populated from analysis_results
            if "exploitable_findings" in analysis_results and isinstance(analysis_results["exploitable_findings"], list):
                self.exploitable_findings = analysis_results["exploitable_findings"]
            elif "exploitable" in analysis_results and isinstance(analysis_results["exploitable"], list):
                # Fallback for modules that might return the list under 'exploitable'
                self.exploitable_findings = analysis_results["exploitable"]
            else:
                self.exploitable_findings = []

            recommendation = self.recommend()
            exploitation_results = {}
            if self.exploitable_findings:
                exploitation_results = self.exploit()
            return {
                "module_name": self.module_name,
                "technique_id": self.technique_id,
                "description": self.description,
                "findings": self.findings,
                "exploitable_findings": self.exploitable_findings,
                "analysis": analysis_results,
                "recommendation": recommendation,
                "exploitation": exploitation_results
            }
        else:
            self.logger.info(f"No findings for {self.module_name} module.")
            return {
                "module_name": self.module_name,
                "technique_id": self.technique_id,
                "description": self.description,
                "findings": [],
                "exploitable_findings": [],
                "analysis": {"exploitable": False, "ai_context": self._generate_ai_context("No findings."), "recommendations": []},
                "recommendation": {"action": "monitor", "reason": "No findings."}
            }

    def _generate_ai_context(self, summary: str) -> str:
        # This method should be overridden by subclasses for more specific context
        return f"Module: {self.module_name}, Technique ID: {self.technique_id}. {summary}"

    def _generate_recommendations(self, exploitable_findings: List[Dict[str, Any]]) -> List[str]:
        if not exploitable_findings:
            return ["No specific recommendations as no exploitable findings were identified."]

        num_findings = len(exploitable_findings)
        highest_severity = max([f['severity'] for f in exploitable_findings], key=self._severity_to_int)

        summary_recommendation = f"Identified {num_findings} potentially exploitable findings with a highest severity of {highest_severity.upper()}. Review the full report for detailed recommendations and exploitation steps."
        return [summary_recommendation]

    def _severity_to_int(self, severity: str) -> int:
        return {"low": 0, "medium": 1, "high": 2, "critical": 3}.get(severity.lower(), -1)

LinuxModule= Module