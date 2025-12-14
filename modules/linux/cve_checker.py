"""
CVE Checker Module for RootAI
Technique #18: Known software vulnerabilities detection
"""

from modules.linux.base import LinuxModule
from core.executor import Executor
from core.logger import Logger
from core.validator import Validator
from typing import Dict, Any, List

class CVEChecker(LinuxModule):
    def __init__(self, logger: Logger, executor: Executor, validator: Validator, config: Dict[str, Any]):
        super().__init__(
            logger=logger,
            executor=executor,
            validator=validator,
            config=config,
            module_name="CVEChecker",
            technique_id=18,
            description="Check for known vulnerable software versions"
        )
        
        # Focus on packages with known privilege escalation CVEs
        self.priority_packages = [
            "sudo", "polkit", "policykit-1", "pkexec",  # CVE-2021-4034
            "linux-image", "linux-headers", "kernel",   # Kernel exploits
            "docker", "docker-ce", "containerd",       # Container escapes
            "sshd", "openssh-server",                  # SSH vulnerabilities
        ]
        
        self.found_vulnerable = []
        
    def check(self) -> bool:
        """Check system for potentially vulnerable packages"""
        self.logger.info("[CVE] 🔍 Checking for known vulnerable software...")
        self.logger.explain("Checking versions of common packages with known privilege escalation CVEs")
        
        # First detect package manager
        pm = self._detect_package_manager()
        
        # Check priority packages
        for package in self.priority_packages:
            version = self._get_package_version(package, pm)
            if version:
                if self._is_potentially_vulnerable(package, version):
                    self.found_vulnerable.append({
                        'package': package,
                        'version': version,
                        'severity': self._assess_severity(package, version)
                    })
        
        if self.found_vulnerable:
            self.logger.success(f"[CVE] Found {len(self.found_vulnerable)} potentially vulnerable packages")
            return True
        
        self.logger.info("[CVE] No obviously vulnerable packages found")
        return False
    
    def _detect_package_manager(self) -> str:
        """Detect which package manager is used"""
        # Check for dpkg (Debian/Ubuntu)
        result = self.executor.execute_safe_command("which dpkg")
        if result.get('stdout'):
            return 'dpkg'
        
        # Check for rpm (RHEL/CentOS)
        result = self.executor.execute_safe_command("which rpm")
        if result.get('stdout'):
            return 'rpm'
        
        # Check for pacman (Arch)
        result = self.executor.execute_safe_command("which pacman")
        if result.get('stdout'):
            return 'pacman'
        
        return 'unknown'
    
    def _get_package_version(self, package: str, pm: str) -> str:
        """Get package version based on package manager"""
        if pm == 'dpkg':
            cmd = f"dpkg -l | grep '^ii' | grep '{package}' | awk '{{print $3}}' | head -1"
        elif pm == 'rpm':
            cmd = f"rpm -q {package} 2>/dev/null | grep -v 'not installed' | head -1"
        elif pm == 'pacman':
            cmd = f"pacman -Qi {package} 2>/dev/null | grep Version | awk '{{print $3}}'"
        else:
            return ""
        
        result = self.executor.execute_safe_command(cmd)
        if result.get('stdout'):
            return result['stdout'].strip()
        return ""
    
    def _is_potentially_vulnerable(self, package: str, version: str) -> bool:
        """Basic vulnerability detection (simplified)"""
        # This is a minimal check. In reality, you'd compare against a CVE database
        
        # Check for sudo/pkexec - CVE-2021-4034 (Polkit)
        if package in ['sudo', 'polkit', 'policykit-1', 'pkexec']:
            # Very old versions are more likely vulnerable
            try:
                # Simple check: if version < 1.0.5
                ver_parts = version.split('.')
                if len(ver_parts) >= 2:
                    major = int(ver_parts[0]) if ver_parts[0].isdigit() else 0
                    minor = int(ver_parts[1]) if len(ver_parts) > 1 and ver_parts[1].isdigit() else 0
                    if major <= 1 and minor < 5:
                        return True
            except:
                pass
        
        # Kernel version check
        if 'kernel' in package or 'linux' in package:
            # Check for very old kernels
            if version.startswith('2.') or version.startswith('3.'):
                return True
            if version.startswith('4.') and int(version.split('.')[1]) < 4:
                return True
        
        return False
    
    def _assess_severity(self, package: str, version: str) -> str:
        """Assign severity based on package type"""
        if package in ['sudo', 'polkit', 'pkexec']:
            return 'critical'
        elif 'kernel' in package or 'linux' in package:
            return 'high'
        else:
            return 'medium'
    
    def analyze(self) -> Dict[str, Any]:
        """Analyze found vulnerabilities"""
        if not self.found_vulnerable:
            return {'exploitable': [], 'ai_context': 'No vulnerable packages found'}
        
        self.logger.info("[CVE] 🔬 Analyzing vulnerable packages...")
        
        for vuln in self.found_vulnerable:
            if vuln['severity'] == 'critical':
                self.logger.critical(f"[CVE] 🚨 CRITICAL: {vuln['package']} {vuln['version']}")
            elif vuln['severity'] == 'high':
                self.logger.warning(f"[CVE] ⚠️  HIGH: {vuln['package']} {vuln['version']}")
            else:
                self.logger.info(f"[CVE] ℹ️  MEDIUM: {vuln['package']} {vuln['version']}")
        
        return {
            'exploitable': self.found_vulnerable,
            'ai_context': self._generate_ai_context(),
            'recommendations': ['Check CVE databases for exact vulnerabilities', 'Update packages if possible']
        }
    
    def _generate_ai_context(self) -> str:
        """Generate context for AI analysis"""
        context = "POTENTIALLY VULNERABLE PACKAGES:\n"
        
        for vuln in self.found_vulnerable:
            context += f"- {vuln['package']} {vuln['version']} (Severity: {vuln['severity']})\n"
        
        context += "\nNEXT STEPS:\n"
        context += "1. Verify exact CVE numbers for these versions\n"
        context += "2. Search for public exploits matching OS and version\n"
        context += "3. Check if safe exploitation is possible\n"
        
        return context