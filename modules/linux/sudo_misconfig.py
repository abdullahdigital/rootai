"""
Sudo Misconfiguration Module for RootAI
Technique #4: Sudo privileges abuse
"""

from modules.linux.base import LinuxModule
from utils.logger import Logger
from core.executor import Executor
from core.validator import Validator
from typing import Dict, Any, List
import re

class SudoMisconfig(LinuxModule):
    def __init__(self, logger: Logger, executor: Executor, validator: Validator, config: Dict[str, Any]):
        super().__init__(logger, executor, validator, config, "SudoMisconfig", 4,
                        "Check for sudo misconfigurations and GTFOBins abuse")
        
        # GTFOBins commands that are commonly exploitable
        self.gtfobins_high_risk = ["find", "less", "more", "nmap", "awk", "python", "perl", "ruby", "php"]
        self.gtfobins_medium_risk = ["vim", "vi", "nano", "man", "date", "cp", "mv", "cat"]
        
        self.sudo_entries = []
        
    def check(self) -> bool:
        """Check sudo privileges for current user"""
        self.logger.info("[SUDO] 🔍 Checking sudo privileges...")
        
        # Use sudo -ll for more detailed output (requires sudo permission)
        cmd = "sudo -ll 2>/dev/null || sudo -l 2>/dev/null"
        result = self.executor.execute_safe_command(cmd)
        
        if not result.get('success') or "not allowed to run sudo" in result.get('stderr', ''):
            self.logger.info("[SUDO] No sudo access or password required")
            return False
            
        if result.get('stdout'):
            self.sudo_entries = [line.strip() for line in result['stdout'].split('\n') 
                               if line.strip() and not line.startswith('Matching Defaults')]
            
            if self.sudo_entries:
                self.logger.success(f"[SUDO] Found {len(self.sudo_entries)} sudo entries")
                return True
        
        self.logger.info("[SUDO] No sudo privileges found")
        return False
    
    def analyze(self) -> Dict[str, Any]:
        """Analyze sudo entries for misconfigurations"""
        if not self.sudo_entries:
            return {'exploitable': []}
        
        self.logger.info("[SUDO] 🔬 Analyzing sudo entries for vulnerabilities...")
        
        exploitable = []
        raw_output = "\n".join(self.sudo_entries)
        
        # Check for critical misconfigurations
        if "(ALL : ALL) NOPASSWD: ALL" in raw_output or "(ALL) NOPASSWD: ALL" in raw_output:
            finding = {
                'type': 'sudo_nopasswd_all',
                'severity': 'critical',
                'description': 'User can run ALL commands as ANY user without password',
                'command': 'ALL',
                'exploit': 'sudo su',
                'confidence': 'high'
            }
            exploitable.append(finding)
            self.logger.critical(f"[SUDO] 🚨 CRITICAL: NOPASSWD: ALL - Full root access without password")
        
        # Check for NOPASSWD on specific commands
        nopasswd_pattern = r"NOPASSWD:\s*([^\s,]+)"
        for match in re.finditer(nopasswd_pattern, raw_output):
            cmd = match.group(1)
            if cmd != "ALL":
                finding = {
                    'type': 'sudo_nopasswd_specific',
                    'severity': 'high',
                    'description': f'Can run {cmd} as root without password',
                    'command': cmd,
                    'exploit': f'Check GTFOBins for {cmd}',
                    'confidence': 'medium'
                }
                exploitable.append(finding)
                self.logger.warning(f"[SUDO] ⚠️  HIGH: NOPASSWD: {cmd} - Check GTFOBins")
        
        # Check for GTFOBins commands (even with password)
        for cmd in self.gtfobins_high_risk:
            if cmd in raw_output.lower():
                finding = {
                    'type': 'gtfobins_high_risk',
                    'severity': 'high',
                    'description': f'Can run {cmd} via sudo (high-risk GTFOBins command)',
                    'command': cmd,
                    'exploit': f'GTFOBins technique for {cmd}',
                    'confidence': 'medium'
                }
                exploitable.append(finding)
                self.logger.warning(f"[SUDO] ⚠️  HIGH: {cmd} - High-risk GTFOBins command")
        
        return {
            'exploitable': exploitable,
            'entries_count': len(self.sudo_entries),
            'ai_context': self._generate_ai_context(exploitable, raw_output)
        }
    
    def _generate_ai_context(self, exploitable: List[Dict[str, Any]], raw_output: str) -> str:
        """Generate context for AI advisor"""
        context = "SUDO MISCONFIGURATION ANALYSIS:\n"
        context += f"Total sudo entries found: {len(self.sudo_entries)}\n"
        context += f"Exploitable misconfigurations: {len(exploitable)}\n\n"
        
        if exploitable:
            context += "FINDINGS:\n"
            for exp in exploitable:
                context += f"- {exp['type']}: {exp['description']} (Severity: {exp['severity']})\n"
        
        context += "\nRAW SUDO OUTPUT (first 20 lines):\n"
        context += "\n".join(self.sudo_entries[:20])
        
        return context