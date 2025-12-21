from modules.linux.base import LinuxModule
from core.executor import Executor
from utils.logger import Logger
from core.validator import Validator
from typing import Dict, Any, List
import os

class SensitiveFiles(LinuxModule):
    def __init__(self, logger: Logger, executor: Executor, validator: Validator, config: Dict[str, Any], module_name: str, technique_id: int):
        super().__init__(
            logger=logger,
            executor=executor,
            validator=validator,
            config=config,
            module_name=module_name,
            technique_id=technique_id,
            description="Detect sensitive files with insecure permissions"
        )
        self.exploitable_findings: List[Dict[str, Any]] = []

        self.sensitive_file_paths = [
            "/etc/shadow",
            "/etc/passwd",
            "/etc/sudoers",
            "/etc/sudoers.d/*",
            "/var/log/auth.log",
            "/var/log/syslog",
            "/root/.bashrc",
            "/root/.profile"
        ]

    def check(self) -> bool:
        self.logger.info("[SENSITIVE] 🔍 Scanning for sensitive files with insecure permissions...")
        self.exploitable_findings = []
        found_any = False

        for file_pattern in self.sensitive_file_paths:
            find_command = f"find {file_pattern} -type f 2>/dev/null"
            file_result = self.executor.run_command(find_command)
            
            if file_result.get("stdout"):
                target_files = file_result["stdout"].strip().splitlines()
                for file in target_files:
                    if file.strip() and self.validator.is_safe_path(file):
                        # Check file permissions
                        permissions_command = f"stat -c '%a %U %G' '{file}'"
                        permissions_result = self.executor.run_command(permissions_command)
                        
                        if permissions_result.get("stdout"):
                            try:
                                mode, owner, group = permissions_result["stdout"].strip().split()
                                filename = os.path.basename(file)
                                found_any = True
                                
                                # Specific checks for highly sensitive files
                                if filename == "shadow":
                                    # /etc/shadow should only be readable by root
                                    if int(mode, 8) & 0o077 != 0:  # Check if group or others have any permissions
                                        finding = {
                                            "type": "Critical Sensitive File Exposure",
                                            "description": f"Restricted file {file} has insecure permissions (mode: {mode}, owner: {owner}, group: {group}).",
                                            "file": file,
                                            "permissions": mode,
                                            "severity": "critical",
                                            "exploit": "Password hash extraction possible"
                                        }
                                        self.exploitable_findings.append(finding)
                                        self.logger.critical(f"[SENSITIVE] 🚨 CRITICAL: {file} mode={mode}")
                                
                                elif filename == "sudoers" or "sudoers" in filename:
                                    # /etc/sudoers and files in /etc/sudoers.d should only be readable by root
                                    if int(mode, 8) & 0o077 != 0:
                                        finding = {
                                            "type": "Critical Sensitive File Exposure",
                                            "description": f"Restricted file {file} has insecure permissions (mode: {mode}, owner: {owner}, group: {group}).",
                                            "file": file,
                                            "permissions": mode,
                                            "severity": "critical",
                                            "exploit": "Sudo rule modification possible"
                                        }
                                        self.exploitable_findings.append(finding)
                                        self.logger.critical(f"[SENSITIVE] 🚨 CRITICAL: {file} mode={mode}")
                                
                                else:
                                    # General check for other sensitive files
                                    if (int(mode, 8) & 0o002 != 0) or (int(mode, 8) & 0o020 != 0 and owner != "root"):
                                        finding = {
                                            "type": "Sensitive File Insecure Permissions",
                                            "description": f"Sensitive file {file} has group/other write access (mode: {mode}, owner: {owner}, group: {group}).",
                                            "file": file,
                                            "permissions": mode,
                                            "severity": "high",
                                            "exploit": "File modification possible"
                                        }
                                        self.exploitable_findings.append(finding)
                                        self.logger.warning(f"[SENSITIVE] ⚠️  HIGH: {file} mode={mode}")
                                        
                            except (ValueError, AttributeError) as e:
                                self.logger.debug(f"[SENSITIVE] Error parsing permissions for {file}: {e}")
        
        if found_any and not self.exploitable_findings:
            self.logger.info("[SENSITIVE] Sensitive files found but permissions are secure")
        
        return len(self.exploitable_findings) > 0

    def analyze(self) -> Dict[str, Any]:
        if not self.exploitable_findings:
            return {
                "exploitable": [],
                "ai_context": "No sensitive files with insecure permissions found.",
                "recommendations": []
            }
        
        self.logger.info(f"[SENSITIVE] 🔬 Analyzing {len(self.exploitable_findings)} findings...")
        
        return {
            "exploitable": self.exploitable_findings,
            "ai_context": self._generate_ai_context(),
            "recommendations": self._generate_recommendations()
        }
    
    def _generate_ai_context(self) -> str:
        """Generate AI context from findings"""
        if not self.exploitable_findings:
            return "No sensitive file permission issues found."
        
        context = "SENSITIVE FILES ANALYSIS:\n"
        context += f"Total insecure files: {len(self.exploitable_findings)}\n"
        
        critical_count = sum(1 for f in self.exploitable_findings if f['severity'] == 'critical')
        high_count = sum(1 for f in self.exploitable_findings if f['severity'] == 'high')
        
        context += f"Critical: {critical_count}, High: {high_count}\n\n"
        
        if critical_count > 0:
            context += "CRITICAL FILES:\n"
            for f in self.exploitable_findings:
                if f['severity'] == 'critical':
                    context += f"- {f['file']} (mode: {f['permissions']}) - {f['description']}\n"
        
        return context
    
    def _generate_recommendations(self) -> List[str]:
        """Generate recommendations"""
        recs = []
        
        if self.exploitable_findings:
            recs.append(f"Found {len(self.exploitable_findings)} sensitive files with insecure permissions")
            
            for finding in self.exploitable_findings[:3]:  # Show first 3
                if finding['severity'] == 'critical':
                    recs.append(f"  • CRITICAL: Fix permissions on {finding['file']} (currently: {finding['permissions']})")
                else:
                    recs.append(f"  • HIGH: Review permissions on {finding['file']}")
        else:
            recs.append("No sensitive file permission issues found")
        
        return recs

    def recommend(self) -> Dict[str, Any]:
        if not self.exploitable_findings:
            return {
                "action": "skip",
                "reason": "No sensitive files with insecure permissions found",
                "confidence": "low"
            }
        
        # Prioritize critical findings
        critical_findings = [f for f in self.exploitable_findings if f['severity'] == 'critical']
        
        if critical_findings:
            target = critical_findings[0]
            return {
                "action": "exploit",
                "target": target['file'],
                "technique": "File permission abuse",
                "method": f"Read/modify {target['file']} due to insecure permissions",
                "confidence": "high",
                "safe_mode_allowed": False
            }
        
        # Otherwise high severity
        high_findings = [f for f in self.exploitable_findings if f['severity'] == 'high']
        if high_findings:
            target = high_findings[0]
            return {
                "action": "investigate",
                "target": target['file'],
                "technique": "File access verification",
                "confidence": "medium",
                "safe_mode_allowed": True
            }
        
        return {
            "action": "monitor",
            "reason": "Low severity findings only",
            "confidence": "low"
        }