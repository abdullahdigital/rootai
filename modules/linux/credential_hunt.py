"""
Credential Hunt Module for RootAI
Technique #12: Credential harvesting detection
"""

from modules.linux.base import Module  # FIXED: Use Module not LinuxModule
from core.executor import Executor
from utils.logger import Logger
from core.validator import Validator
from typing import Dict, Any, List
import re
import shlex

class CredentialHunt(Module):  # FIXED: Inherit from Module
    def __init__(self, logger: Logger, executor: Executor, validator: Validator, config: Dict[str, Any], module_name: str, technique_id: int):
        super().__init__(
            logger=logger,
            executor=executor,
            validator=validator,
            config=config,
            module_name=module_name,
            technique_id=technique_id,
            description="Detects exposed credentials in common files/locations"
        )
        
        self.exploitable_findings: List[Dict[str, Any]] = []
        
        # Pre-compile regex patterns for efficiency
        self.patterns = [
            re.compile(r"(?i)(pass|password|secret|key|token|api_key|credential|auth)\s*=\s*['\"]?[^\s'\"]+['\"]?"),
            re.compile(r"ssh-rsa\s+[A-Za-z0-9+/]+=+"),
            re.compile(r"Bearer\s+[A-Za-z0-9-_.~+/]+"),
            re.compile(r"(?i)aws_access_key_id\s*=\s*[A-Z0-9]{20}"),
            re.compile(r"(?i)aws_secret_access_key\s*=\s*[a-zA-Z0-9/+]{40}"),
        ]

    def check(self) -> bool:
        """Scan for exposed credentials in common files"""
        self.logger.info("[CREDS] 🔍 Scanning for exposed credentials...")
        self.exploitable_findings = []  # Clear previous findings
        
        found_any = False
        
        # Check for world-readable sensitive files in /home
        cmd = "find /home -name '.*history' -o -name '.env' -o -name 'config*' -type f -perm -o+r 2>/dev/null | head -20"
        result = self.executor.run_command(cmd)
        
        if result.get('stdout'):
            files = [f.strip() for f in result['stdout'].split('\n') if f.strip()]
            for file in files:
                if self._check_file_credentials(file):
                    found_any = True
        
        # Check common credential file locations
        common_paths = [
            "/home/*/.bash_history",
            "/home/*/.ssh/",
            "/etc/environment",
            "/var/www/html/.env",
            "/opt/"
        ]
        
        for path in common_paths:
            cmd = f"find {path} -type f -name '*.env' -o -name '*.conf' -o -name '*.config' 2>/dev/null | head -10"
            result = self.executor.run_command(cmd)
            
            if result.get('stdout'):
                files = [f.strip() for f in result['stdout'].split('\n') if f.strip()]
                for file in files:
                    if self._check_file_credentials(file):
                        found_any = True
        
        if found_any:
            self.logger.success(f"[CREDS] Found {len(self.exploitable_findings)} credential exposures")
        else:
            self.logger.info("[CREDS] No exposed credentials found")
        
        return found_any

    def _check_file_credentials(self, file_path: str) -> bool:
        """Check a single file for credentials"""
        try:
            # Read first 100 lines of file safely
            cmd = f"head -100 {shlex.quote(file_path)} 2>/dev/null"
            result = self.executor.run_command(cmd, shell=True)
            
            if not result.get('stdout'):
                return False
                
            content = result['stdout']
            matches = []
            
            # Search for credential patterns
            for pattern in self.patterns:
                for match in pattern.finditer(content):
                    if match.group():
                        matches.append(match.group()[:50])  # Truncate long matches
            
            if matches:
                # Create finding
                finding = {
                    "type": "Exposed Credentials",
                    "description": f"Potential credentials found in {file_path}",
                    "file": file_path,
                    "matches": matches[:5],  # Limit to 5 matches
                    "severity": "high",
                    "exploit": f"Review {file_path} for usable credentials"
                }
                
                self.exploitable_findings.append(finding)
                self.logger.warning(f"[CREDS] ⚠️  HIGH: {finding['description']}")
                
                # Log sample matches
                for match in matches[:3]:
                    self.logger.debug(f"[CREDS]   Found: {match}")
                
                return True
                
        except Exception as e:
            self.logger.debug(f"[CREDS] Error checking {file_path}: {e}")
        
        return False

    def analyze(self) -> Dict[str, Any]:
        """Analyze found credentials for exploitation potential"""
        if not self.exploitable_findings:
            return {
                "exploitable": [],
                "ai_context": "No exposed credentials found",
                "recommendations": ["Continue enumeration"]
            }
        
        self.logger.info(f"[CREDS] 🔬 Analyzing {len(self.exploitable_findings)} findings...")
        
        summary = f"Identified {len(self.exploitable_findings)} credential exposures. Highest severity: {max([f['severity'] for f in self.exploitable_findings], key=self._severity_to_int) if self.exploitable_findings else 'none'}."
        
        # FIXED: Proper indentation for return statement
        return {
            "exploitable": self.exploitable_findings,
            "ai_context": self._generate_ai_context(summary),
            "recommendations": self._generate_recommendations()
        }
    
    def _generate_ai_context(self, summary: str) -> str:
        """Generate AI context from findings"""
        if not self.exploitable_findings:
            return "No credential exposures detected"
        
        context = "CREDENTIAL EXPOSURE ANALYSIS:\n"
        context += f"Total files with exposed credentials: {len(self.exploitable_findings)}\n\n"
        
        for i, finding in enumerate(self.exploitable_findings[:5], 1):  # Show first 5
            context += f"{i}. {finding['file']}\n"
            context += f"   Matches: {len(finding['matches'])} potential credentials\n"
            if finding['matches']:
                context += f"   Sample: {finding['matches'][0]}\n"
        
        return context
    
    def _generate_recommendations(self) -> List[str]:
        """Generate security recommendations"""
        if not self.exploitable_findings:
            return ["No credential issues found"]
        
        recs = [f"Found {len(self.exploitable_findings)} files with exposed credentials"]
        
        # Group by file types/patterns
        env_files = [f for f in self.exploitable_findings if '.env' in f['file']]
        ssh_files = [f for f in self.exploitable_findings if '.ssh' in f['file']]
        config_files = [f for f in self.exploitable_findings if any(x in f['file'] for x in ['.conf', '.config', '.ini'])]
        
        if env_files:
            recs.append(f"  • {len(env_files)} .env files contain credentials")
        if ssh_files:
            recs.append(f"  • {len(ssh_files)} SSH-related files need review")
        if config_files:
            recs.append(f"  • {len(config_files)} configuration files have exposed secrets")
        
        recs.append("  • Remove hardcoded credentials and use secure storage")
        
        return recs

    def recommend(self) -> Dict[str, Any]:
        """Generate exploitation recommendations"""
        if not self.exploitable_findings:
            return {
                "action": "skip",
                "reason": "No exposed credentials found",
                "confidence": "low",
                "safe_mode_allowed": True
            }
        
        # Prioritize findings with AWS keys or tokens
        critical_files = []
        high_files = []
        
        for finding in self.exploitable_findings:
            # Check for AWS keys (most valuable)
            if any('aws' in match.lower() for match in finding['matches']):
                critical_files.append(finding)
            elif any('token' in match.lower() or 'secret' in match.lower() for match in finding['matches']):
                high_files.append(finding)
        
        if critical_files:
            target = critical_files[0]
            return {
                "action": "exploit",
                "target": target['file'],
                "technique": "Credential reuse",
                "method": f"Extract and test credentials from {target['file']}",
                "confidence": "high",
                "safe_mode_allowed": False  # Credential testing may be sensitive
            }
        elif high_files:
            target = high_files[0]
            return {
                "action": "investigate",
                "target": target['file'],
                "technique": "Credential analysis",
                "confidence": "medium",
                "safe_mode_allowed": True  # Investigation is safe
            }
        
        # Default recommendation
        target = self.exploitable_findings[0]
        return {
            "action": "review",
            "target": target['file'],
            "technique": "Manual credential verification",
            "confidence": "low",
            "safe_mode_allowed": True
        }