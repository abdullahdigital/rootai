from modules.linux.base import LinuxModule
from utils.logger import Logger
from core.executor import Executor
from core.validator import Validator
from typing import Dict, Any

class RootScripts(LinuxModule):
    def __init__(self, logger: Logger, executor: Executor, validator: Validator, config: Dict[str, Any], module_name: str, technique_id: int):
        super().__init__(logger, executor, validator, config, module_name, technique_id, 
                        "Find writable scripts executed by root")
        
        self.dirs_to_scan = [
            "/etc/cron.", "/etc/init.d", "/etc/systemd/system",
            "/usr/local/bin", "/usr/local/sbin", "/opt"
        ]

    def check(self) -> bool:
        self.logger.info("[ROOT-SCRIPTS] 🔍 Checking for writable root scripts...")
        
        # Single efficient find command
        cmd = "find /etc /usr/local /opt -type f \\( -name '*.sh' -o -name '*.py' \\)"
        cmd += " -perm -o+w -user root 2>/dev/null | head -30"
        
        result = self.executor.run_command(cmd)
        
        if result.get('stdout'):
            self.results['scripts'] = [s.strip() for s in result['stdout'].split('\n') if s.strip()]
            if self.results['scripts']:
                self.logger.success(f"[ROOT-SCRIPTS] Found {len(self.results['scripts'])} writable root scripts")
                return True
        
        self.logger.info("[ROOT-SCRIPTS] No writable root scripts found")
        return False

    def analyze(self) -> Dict[str, Any]:
        if not self.results.get('scripts'):
            return {'exploitable': []}
        
        exploitable = []
        for script in self.results['scripts']:
            # Categorize by location for severity
            if '/etc/cron' in script:
                severity = 'critical'
                reason = 'Root cron script writable'
            elif '/etc/systemd' in script:
                severity = 'critical'
                reason = 'Systemd service script writable'
            else:
                severity = 'high'
                reason = 'Root-owned script writable'
            
            exploitable.append({
                'script': script,
                'severity': severity,
                'reason': reason
            })
            
            # Log finding
            self.logger.warning(f"[ROOT-SCRIPTS] {severity.upper()}: {script}")
        
        return {
            'exploitable': exploitable,
            'ai_context': f"Found {len(exploitable)} writable root scripts."
        }

    def recommend(self, findings: Dict[str, Any]) -> str:
        """
        Provide recommendations for mitigating risks found by this module.
        """
        if not findings:
            return "No specific recommendations. No root-owned writable scripts found."

        recommendations = ["Review the following root-owned writable scripts for potential misuse or privilege escalation:"]
        for finding in findings.get("root_owned_writable_scripts", []):
            recommendations.append(f"- {finding}")
        recommendations.append("Ensure these scripts are not executable by unprivileged users or that their content is secure.")
        return "\n".join(recommendations)