from modules.linux.base import Module
from utils.logger import Logger
from core.executor import Executor
from core.validator import Validator

from typing import Dict, Any

class APIKeys(LinuxModule):
    def __init__(self, logger: Logger, executor: Executor, validator: Validator, config: Dict[str, Any], module_name: str, technique_id: int):
        super().__init__(
            logger=logger,
            executor=executor,
            validator=validator,
            config=config,
            module_name=module_name,
            technique_id=technique_id,
            description="Detects exposed API keys and other sensitive credentials in common files and directories."
        )
        self.search_paths = [
            "/etc/", "/var/www/", "/opt/", "/srv/", "/home/", "/root/",
            "/var/log/", "/var/mail/", "/var/spool/", "/tmp/",
            "/usr/local/etc/", "/usr/share/",
            "/etc/nginx/sites-enabled/", "/etc/apache2/sites-enabled/"
        ]
        self.api_key_patterns = [
            "API_KEY", "SECRET_KEY", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY",
            "AZURE_CLIENT_SECRET", "GH_TOKEN", "GITHUB_TOKEN", "GITLAB_TOKEN",
            "SLACK_BOT_TOKEN", "TWILIO_AUTH_TOKEN", "STRIPE_API_KEY",
            "password", "passwd", "credential", "token", "secret"
        ]
        self.file_extensions = [".conf", ".cfg", ".env", ".ini", ".json", ".yaml", ".yml", ".xml", ".log", ".txt", ".sh", ".py", ".js", ".php", ".rb", ".go", ".c", ".cpp", ".java"]

    def check(self) -> bool:
        self.logger.info("Scanning for exposed API keys and sensitive credentials...")

        for path in self.search_paths:
            if self.validator.is_safe_path(path):
                # Find files with relevant extensions in the search path
                for ext in self.file_extensions:
                    find_command = f"find {path} -type f -name '*{ext}' -print 2>/dev/null"
                    find_output = self.executor.run_command(find_command)

                    if find_output.get("stdout"):
                        files_to_check = find_output["stdout"].strip().splitlines()
                        for file_path in files_to_check:
                            if self.validator.is_safe_path(file_path):
                                # Grep for API key patterns in the file content
                                for pattern in self.api_key_patterns:
                                    grep_command = f"grep -i -E '{pattern}' {file_path} 2>/dev/null"
                                    grep_output = self.executor.run_command(grep_command)

                                    if grep_output.get("stdout"):
                                        self.exploitable_findings.append({
                                            "type": "Exposed API Key/Sensitive Credential",
                                            "description": f"Potentially exposed API key or sensitive credential found in {file_path}. Matched pattern: {pattern}.",
                                            "file": file_path,
                                            "matches": grep_output["stdout"].strip().splitlines(),
                                            "severity": "Critical"
                                        })
        return len(self.exploitable_findings) > 0

    def analyze(self) -> Dict[str, Any]:
        if not self.exploitable_findings:
            return {'exploitable': [], 'ai_context': 'No exposed API keys or sensitive credentials found.'}
        
        ai_context = self._generate_ai_context(self.exploitable_findings)
        
        return {
            'exploitable': self.exploitable_findings,
            'ai_context': ai_context
        }

    def recommend(self) -> Dict[str, Any]:
        if not self.exploitable_findings:
            return {"action": "None", "reason": "No exposed API keys or sensitive credentials found."}

        recommendations = ["To mitigate risks associated with exposed API keys and sensitive credentials:"]
        for finding in self.exploitable_findings:
            recommendations.append(f"- Review {finding['file']} for the exposed pattern '{finding['matches'][0] if finding['matches'] else ''}' and remove or secure it. Ensure sensitive data is not hardcoded.")
        
        return self._generate_recommendations(recommendations)
