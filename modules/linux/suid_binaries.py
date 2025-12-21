"""
SUID/SGID Binaries Module for RootAI
Technique #1: Exploitable setuid/setgid programs
"""

from modules.linux.base import LinuxModule
from utils.logger import Logger
from core.executor import Executor
from core.validator import Validator
from typing import Dict, Any, List
import re
import os

class SUIDBinaries(LinuxModule):
    """SUID/SGID binaries privilege escalation detection and analysis"""
    
    def __init__(self, logger: Logger, executor: Executor, validator: Validator, config: Dict[str, Any], module_name: str, technique_id: int):
        super().__init__(
            logger=logger,
            executor=executor,
            validator=validator,
            config=config,
            module_name=module_name,
            technique_id=technique_id,
            description="Scan for SUID/SGID binaries with known exploitation paths"
        )
        
        # Database of known exploitable SUID binaries
        self.CRITICAL_SUID = {
            '/bin/bash': {'severity': 'critical', 'exploit': 'bash -p', 'reason': 'Direct shell access as owner'},
            '/bin/sh': {'severity': 'critical', 'exploit': 'sh -p', 'reason': 'Direct shell access as owner'},
            '/usr/bin/bash': {'severity': 'critical', 'exploit': 'bash -p', 'reason': 'Direct shell access as owner'},
            '/usr/bin/sudo': {'severity': 'critical', 'exploit': 'sudo su', 'reason': 'Can execute commands as root'},
            '/usr/bin/pkexec': {'severity': 'critical', 'exploit': 'CVE-2021-4034', 'reason': 'Polkit privilege escalation'},
            '/usr/bin/passwd': {'severity': 'high', 'exploit': 'Race condition', 'reason': 'Can modify password database'}
        }
        
        self.GTFOBINS_SUID = [
            '/usr/bin/find', '/usr/bin/nmap', '/usr/bin/less', '/usr/bin/more',
            '/usr/bin/nano', '/usr/bin/vim', '/usr/bin/vi', '/usr/bin/awk',
            '/usr/bin/man', '/usr/bin/date', '/usr/bin/cp', '/usr/bin/mv',
            '/usr/bin/gdb', '/usr/bin/git', '/usr/bin/php', '/usr/bin/python',
            '/usr/bin/perl', '/usr/bin/ruby', '/usr/bin/lua', '/usr/bin/expect'
        ]
        
        # Store findings
        self.suid_found = []
        self.exploitable = []
        
    def check(self) -> bool:
        """Check for SUID binaries on the system"""
        self.logger.info("[SUID] 🔍 Scanning for SUID/SGID binaries...")
        self.logger.info("SUID (Set User ID) binaries execute with owner's privileges, "
                          "often root. Misconfigured or vulnerable SUID binaries can lead "
                          "to privilege escalation.")
        
        # Command to find SUID binaries safely
        if self.config.get('safe_mode', True):
            cmd = "find /usr/bin /bin /sbin /usr/sbin -type f -perm -4000 2>/dev/null"
        else:
            cmd = "find / -type f -perm -4000 2>/dev/null | head -100"
        
        result = self.executor.run_command(cmd, shell=True)
        
        if not result.get('success'):
            self.logger.warning("[SUID] Failed to enumerate SUID binaries")
            return False
        
        if result.get('stdout'):
            self.suid_found = [b.strip() for b in result['stdout'].split('\n') if b.strip()]
            self.logger.success(f"[SUID] Found {len(self.suid_found)} SUID binaries")
            
            # Log first 10 binaries found
            for binary in self.suid_found[:10]:
                self.logger.debug(f"[SUID]   • {binary}")
            if len(self.suid_found) > 10:
                self.logger.debug(f"[SUID]   ... and {len(self.suid_found) - 10} more")
            
            return True
        else:
            self.logger.info("[SUID] No SUID binaries found")
            return False
    
    def analyze(self) -> Dict[str, Any]:
        """Analyze found SUID binaries for exploitation potential"""
        if not self.suid_found:
            return {'exploitable': [], 'recommendations': []}
        
        self.logger.info("[SUID] 🔬 Analyzing SUID binaries for known vulnerabilities...")
        
        for binary in self.suid_found:
            analysis = self._analyze_binary(binary)
            if analysis['severity'] in ['critical', 'high']:
                self.exploitable.append(analysis)
                self._log_finding(binary, analysis)
        
        # Generate AI prompt context
        ai_context = self._generate_ai_context()
        
        return {
            'exploitable': self.exploitable,
            'total_found': len(self.suid_found),
            'ai_context': ai_context,
            'recommendations': self._generate_recommendations()
        }
    
    def _analyze_binary(self, binary_path: str) -> Dict[str, Any]:
        """Analyze a single SUID binary"""
        
        # Check against known critical SUID
        if binary_path in self.CRITICAL_SUID:
            info = self.CRITICAL_SUID[binary_path]
            return {
                'binary': binary_path,
                'severity': info['severity'],
                'category': 'known_critical',
                'reason': info['reason'],
                'exploit_method': info['exploit'],
                'confidence': 'high'
            }
        
        # Check against GTFOBins database
        if binary_path in self.GTFOBINS_SUID:
            return {
                'binary': binary_path,
                'severity': 'high',
                'category': 'gtfobins',
                'reason': 'Listed on GTFOBins with known exploitation methods',
                'exploit_method': 'GTFOBins technique',
                'confidence': 'medium'
            }
        
        # Check for unusual locations (custom binaries)
        standard_paths = ['/bin/', '/sbin/', '/usr/bin/', '/usr/sbin/', '/usr/local/bin/']
        if not any(binary_path.startswith(path) for path in standard_paths):
            return {
                'binary': binary_path,
                'severity': 'medium',
                'category': 'custom_binary',
                'reason': 'Custom SUID binary in non-standard location',
                'exploit_method': 'Manual analysis required',
                'confidence': 'low'
            }
        
        # Default - low risk system binary
        return {
            'binary': binary_path,
            'severity': 'info',
            'category': 'system_binary',
            'reason': 'Standard system SUID binary',
            'exploit_method': 'None known',
            'confidence': 'low'
        }
    
    def _log_finding(self, binary: str, analysis: Dict[str, Any]):
        """Log finding with appropriate severity level"""
        if analysis['severity'] == 'critical':
            self.logger.critical(
                f"[SUID] 🚨 CRITICAL: {binary} - {analysis['reason']}\n"
                f"       Exploit: {analysis.get('exploit_method', 'Unknown')}"
            )
        elif analysis['severity'] == 'high':
            self.logger.warning(
                f"[SUID] ⚠️  HIGH: {binary} - {analysis['reason']}\n"
                f"       Check GTFOBins for exploitation methods"
            )
        elif analysis['severity'] == 'medium':
            self.logger.info(
                f"[SUID] ℹ️  MEDIUM: {binary} - {analysis['reason']}\n"
                f"       Requires manual investigation"
            )
    
    def _generate_ai_context(self) -> str:
        """Generate context for AI analysis"""
        context = "SUID BINARIES ANALYSIS CONTEXT:\n"
        context += f"Total SUID binaries found: {len(self.suid_found)}\n"
        context += f"Exploitable candidates: {len(self.exploitable)}\n\n"
        
        if self.exploitable:
            context += "EXPLOITABLE BINARIES:\n"
            for exp in self.exploitable:
                context += (f"- {exp['binary']} | Severity: {exp['severity'].upper()} | "
                          f"Reason: {exp['reason']} | Method: {exp.get('exploit_method', 'N/A')}\n")
        else:
            context += "No immediately exploitable SUID binaries found.\n"
        
        context += "\nRECOMMENDED ACTIONS:\n"
        context += "1. Verify binary permissions and ownership\n"
        context += "2. Check GTFOBins for exploitation techniques\n"
        context += "3. Test in safe mode if binary is in critical list\n"
        
        return context
    
    def _generate_recommendations(self) -> List[str]:
        """Generate security recommendations"""
        recs = []
        
        if self.exploitable:
            recs.append(f"Found {len(self.exploitable)} potentially exploitable SUID binaries")
            for exp in self.exploitable:
                if exp['severity'] == 'critical':
                    recs.append(f"Remove SUID bit from {exp['binary']} if not required")
                elif exp['severity'] == 'high':
                    recs.append(f"Audit {exp['binary']} for legitimate SUID requirement")
        
        if len(self.suid_found) > 50:
            recs.append("High number of SUID binaries detected - consider reducing attack surface")
        
        if not recs:
            recs.append("No significant SUID issues detected")
        
        return recs
    
    def recommend(self) -> Dict[str, Any]:
        """Generate exploitation recommendations based on analysis"""
        if not self.exploitable:
            return {'action': 'skip', 'reason': 'No exploitable SUID binaries found'}
        
        # Prioritize by severity
        critical_bins = [e for e in self.exploitable if e['severity'] == 'critical']
        high_bins = [e for e in self.exploitable if e['severity'] == 'high']
        
        if critical_bins:
            target = critical_bins[0]
            return {
                'action': 'exploit',
                'target': target['binary'],
                'technique': target.get('exploit_method', 'SUID privilege escalation'),
                'confidence': 'high',
                'safe_mode_allowed': self.config.get('safe_mode', True)
            }
        elif high_bins:
            target = high_bins[0]
            return {
                'action': 'investigate',
                'target': target['binary'],
                'technique': 'Check GTFOBins for specific methods',
                'confidence': 'medium',
                'safe_mode_allowed': True
            }
        
        return {'action': 'monitor', 'reason': 'Low severity findings only'}