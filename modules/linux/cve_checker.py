"""
CVE Checker Module for RootAI
Technique #18: Known software vulnerabilities detection
"""

from modules.linux.base import Module
from core.executor import Executor
from utils.logger import Logger
from core.validator import Validator
from typing import Dict, Any, List

class CVEChecker(Module):
    def __init__(self, logger: Logger, executor: Executor, validator: Validator, config: Dict[str, Any], module_name: str, technique_id: int):
        super().__init__(
            logger=logger,
            executor=executor,
            validator=validator,
            config=config,
            module_name=module_name,
            technique_id=technique_id,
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
        self.logger.info("Checking versions of common packages with known privilege escalation CVEs")
        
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
        result = self.executor.run_command("which dpkg")
        if result.get('stdout'):
            return 'dpkg'
        
        # Check for rpm (RHEL/CentOS)
        result = self.executor.run_command("which rpm")
        if result.get('stdout'):
            return 'rpm'
        
        # Check for pacman (Arch)
        result = self.executor.run_command("which pacman")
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
        
        result = self.executor.run_command(cmd)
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

    def _severity_to_int(self, severity: str) -> int:
        return {"low": 0, "medium": 1, "high": 2, "critical": 3}.get(severity.lower(), -1)

    def analyze(self) -> Dict[str, Any]:
        """Analyze found vulnerabilities"""
        self.logger.info("Analyzing collected CVE findings...")
        if not self.found_vulnerable:
            self.exploitable_findings = []
            return {
                "exploitable": False,
                "ai_context": self._generate_ai_context("No vulnerable packages found."),
                "recommendations": []
            }

        self.exploitable_findings = []
        for vuln in self.found_vulnerable:
            finding = {
                'type': "Known Software Vulnerability",
                'description': f"{vuln['package']} v{vuln['version']} is potentially vulnerable.",
                'severity': vuln['severity'],
                'package': vuln['package'],
                'version': vuln['version']
            }
            self.exploitable_findings.append(finding)

        analysis_results = {
            "exploitable": True,
            "ai_context": self._generate_ai_context(
                f"Identified {len(self.exploitable_findings)} potentially vulnerable packages. Highest severity: {max([f['severity'] for f in self.exploitable_findings], key=self._severity_to_int) if self.exploitable_findings else 'none'}."
            ),
            "recommendations": self._generate_recommendations(self.exploitable_findings)
        }
        return analysis_results
    
    def recommend(self) -> Dict[str, Any]:
        """Provide recommendations for found vulnerabilities"""
        if not self.exploitable_findings:
            return {"action": "None", "reason": "No exploitable CVEs found.", "recommendations": []}

        return self._generate_recommendations(self.exploitable_findings)

    def exploit(self) -> Dict[str, Any]:
        """Attempt to exploit identified CVEs"""
        self.logger.info("[CVE] Attempting to exploit identified CVEs...")
        exploitation_results = []

        if not self.exploitable_findings:
            self.logger.info("[CVE] No exploitable findings to attempt exploitation.")
            return {'exploited': False, 'details': []}

        # Placeholder for actual exploitation logic
        # In a real scenario, this would involve specific commands/scripts
        # for each identified CVE and package version.
        for finding in self.exploitable_findings:
            self.logger.warning(f"[CVE] No automated exploit available for {finding['package']} v{finding['version']}. Manual intervention required.")
            exploitation_results.append({
                'type': finding['type'],
                'package': finding['package'],
                'version': finding['version'],
                'success': False,
                'output': "No automated exploit available.",
                'manual_command': "Refer to CVE details for manual exploitation steps."
            })

        return {'exploited': False, 'details': exploitation_results}