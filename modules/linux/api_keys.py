from modules.linux.base import Module
from utils.logger import Logger
from modules.linux.executor import Executor
from modules.linux.validator import Validator
from typing import Dict, Any

class APIKeys(Module):
    def __init__(self, logger: Logger, executor: Executor, validator: Validator, config: Dict[str, Any]):
        super().__init__(logger, executor, validator, config, "APIKeys", 1010, "Detects exposed API keys and other sensitive credentials in common files and directories.")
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
                    find_output = self.executor.execute_command(find_command)

                    if find_output.get("stdout"):
                        files_to_check = find_output["stdout"].strip().splitlines()
                        for file_path in files_to_check:
                            if self.validator.is_safe_path(file_path):
                                # Grep for API key patterns in the file content
                                for pattern in self.api_key_patterns:
                                    grep_command = f"grep -i -E '{pattern}' {file_path} 2>/dev/null"
                                    grep_output = self.executor.execute_command(grep_command)

                                    if grep_output.get("stdout"):
                                        self.results["potential_vectors"].append({
                                            "type": "Exposed API Key/Sensitive Credential",
                                            "description": f"Potentially exposed API key or sensitive credential found in {file_path}. Matched pattern: {pattern}.",
                                            "file": file_path,
                                            "matches": grep_output["stdout"].strip().splitlines(),
                                            "severity": "Critical"
                                        })
        return len(self.results.get("potential_vectors", [])) > 0

    def analyze(self) -> Dict[str, Any]:
        if not self.results.get("potential_vectors"):
            return {'exploitable': []}
        
        exploitable_findings = []
        for vector in self.results["potential_vectors"]:
            exploitable_findings.append({
                'type': vector['type'],
                'description': vector['description'],
                'severity': vector['severity'],
                'file': vector['file']
            })
        
        return {
            'exploitable': exploitable_findings,
            'ai_context': f"Found {len(exploitable_findings)} potential API key/sensitive credential exposure vectors."
        }

    def recommend(self) -> Dict[str, Any]:
        if not self.results.get("potential_vectors"):
            return {"action": "None", "reason": "No exposed API keys or sensitive credentials found."}

        recommendations = ["To mitigate risks associated with exposed API keys and sensitive credentials:"]
        for finding in self.results["potential_vectors"]:
            recommendations.append(f"- Review {finding['file']} for the exposed pattern '{finding['matches'][0] if finding['matches'] else ''}' and remove or secure it. Ensure sensitive data is not hardcoded.")
        
        return {"action": "Implement security best practices", "reason": "Exposed API keys or sensitive credentials found.", "details": recommendations}
