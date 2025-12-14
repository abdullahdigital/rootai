from modules.linux.base import LinuxModule
from core.executor import Executor
from core.logger import Logger
from core.validator import Validator
from typing import Dict, Any, List
import re
import shlex

class CredentialHunt(LinuxModule):
    def __init__(self, logger: Logger, executor: Executor, validator: Validator, config: Dict[str, Any]):
        super().__init__(
            logger=logger,
            executor=executor,
            validator=validator,
            config=config,
            module_name="CredentialHunt",
            technique_id=12,
            description="Detects exposed credentials in common files/locations"
        )
        
        self.exploitable_findings = []
        self.findings = []
        
        # Your existing paths and patterns...
        self.credential_paths = [
            "/home/*/.bash_history",
            "/home/*/.zsh_history",
            "/etc/environment",
            "/etc/profile",
            "/var/www/html/.env",
            "/opt/*/config.ini",
            "/root/.ssh/authorized_keys"
        ]
        
        # Pre-compile regex patterns for efficiency
        self.patterns = [
            re.compile(r"(?i)(pass|password|secret|key|token|api_key|credential|auth)\s*=\s*['\"]?[^\s'\"]+['\"]?"),
            re.compile(r"ssh-rsa\s+[A-Za-z0-9+/]+=+"),
            re.compile(r"Bearer\s+[A-Za-z0-9-_.~+/]+"),
            re.compile(r"(?i)aws_access_key_id\s*=\s*[A-Z0-9]{20}"),
            re.compile(r"(?i)aws_secret_access_key\s*=\s*[a-zA-Z0-9/+]{40}"),
        ]

    def check(self) -> bool:
        self.logger.info("[CREDS] 🔍 Scanning for exposed credentials...")
        found_any = False
        
        # Check for world-readable sensitive files
        cmd = "find /home -name '.*history' -o -name '.env' -o -name 'config*' -type f -perm -o+r 2>/dev/null | head -20"
        result = self.executor.execute_safe_command(cmd)
        
        if result.get('stdout'):
            files = [f.strip() for f in result['stdout'].split('\n') if f.strip()]
            for file in files:
                if self._check_file_credentials(file):
                    found_any = True
        
        return found_any

    def _check_file_credentials(self, file_path: str) -> bool:
        """Check a single file for credentials"""
        try:
            # Read file content safely
            cmd = f"head -100 {shlex.quote(file_path)}"
            result = self.executor.execute_safe_command(cmd)
            
            if not result.get('stdout'):
                return False
                
            content = result['stdout']
            matches = []
            
            for pattern in self.patterns:
                if pattern.search(content):
                    matches.append(pattern.pattern[:30] + "...")
            
            if matches:
                self._log_finding(
                    type="Exposed Credentials",
                    description=f"Potential credentials in {file_path}",
                    file=file_path,
                    matches=matches,
                    severity="high"
                )
                return True
                
        except Exception as e:
            self.logger.debug(f"[CREDS] Error checking {file_path}: {e}")
        
        return False

    def _log_finding(self, **kwargs):
        """Simplified logging"""
        finding = kwargs.copy()
        self.findings.append(finding)
        
        if finding.get('severity') == 'high':
            self.logger.warning(f"[CREDS] ⚠️  HIGH: {finding['description']}")
        else:
            self.logger.info(f"[CREDS] ℹ️  {finding['description']}")

    def analyze(self) -> Dict[str, Any]:
        if not self.findings:
            return {'exploitable': [], 'ai_context': 'No credentials found'}
        
        self.exploitable_findings = [
            {
                'type': f['type'],
                'severity': f['severity'],
                'description': f['description'],
                'exploit': f"Check {f.get('file', 'unknown')} for usable credentials",
                'confidence': 'medium'
            }
            for f in self.findings if f['severity'] in ['high', 'critical']
        ]
        
        return {
            'exploitable': self.exploitable_findings,
            'ai_context': f"Found {len(self.exploitable_findings)} credential exposures"
        }