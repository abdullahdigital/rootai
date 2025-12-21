from modules.linux.base import LinuxModule
from utils.logger import Logger
from core.executor import Executor
from core.validator import Validator
from typing import Dict, Any, List
import os

class CronJobs(LinuxModule):
    def __init__(self, logger: Logger, executor: Executor, validator: Validator, config: Dict[str, Any], module_name: str, technique_id: int):
        super().__init__(
            logger=logger,
            executor=executor,
            validator=validator,
            config=config,
            module_name=module_name,
            technique_id=technique_id,
            description="Scan for misconfigured or exploitable cron jobs (system-wide and user-specific) that can lead to privilege escalation."
        )
        self.exploitable_findings: List[Dict[str, Any]] = []
        self.cron_dirs = [
            "/etc/cron.d",
            "/etc/cron.hourly",
            "/etc/cron.daily",
            "/etc/cron.weekly",
            "/etc/cron.monthly",
            "/var/spool/cron/crontabs" # For user crontabs on some systems
        ]

    def check(self) -> bool:
        self.logger.info("Checking for cron job misconfigurations...")
        found_any = False

        # Check system-wide cron jobs and directories
        for cron_dir in self.cron_dirs:
            if not os.path.exists(cron_dir):
                continue

            command = f"ls -la {cron_dir}"
            output = self.executor.run_command(command)

            if output.get("stdout"):
                for line in output["stdout"].splitlines():
                    if "-rwxrwxrwx" in line or "-rwxr-xr-x" in line and "root" in line:
                        self.exploitable_findings.append({
                            "type": "System Cron Job Misconfiguration",
                            "description": f"Highly suspicious system cron job entry found: {line} in {cron_dir}. This could be a target for modification to execute arbitrary commands as root.",
                            "location": cron_dir,
                            "details": line,
                            "severity": "high",
                            "exploit": "Investigate the script being executed and its permissions. If modifiable, inject malicious commands."
                        })
                        self.logger.critical(f"Potentially exploitable system cron job found in {cron_dir}: {line}")
                        found_any = True

        # Check user crontabs
        command_users = "getent passwd | cut -d: -f1"
        users_output = self.executor.run_command(command_users)
        if users_output.get("stdout"):
            users = users_output["stdout"].strip().splitlines()
            for user in users:
                # Avoid checking system users that typically don't have crontabs
                if user in ["root", "daemon", "bin", "sys", "sync", "games", "man", "lp", "mail", "news", "uucp", "proxy", "www-data", "backup", "list", "irc", "gnats", "nobody", "systemd-timesync", "systemd-network", "systemd-resolve", "systemd-bus-proxy", "_apt", "messagebus", "usbmux", "dnsmasq", "rtkit", "pulse", "saned", "avahi", "colord", "hplip", "geoclue", "gdm", "speech-dispatcher", "whoopsie", "kernoops", "syslog", "_ssh", "sshd"]:
                    continue

                command_crontab = f"crontab -l -u {user}"
                crontab_output = self.executor.run_command(command_crontab)
                if crontab_output.get("stdout") and "no crontab for" not in crontab_output["stdout"]:
                    for line in crontab_output["stdout"].splitlines():
                        if line.strip() and not line.strip().startswith("#"):
                            self.exploitable_findings.append({
                                "type": "User Cron Job Misconfiguration",
                                "description": f"Suspicious user cron job entry found: {line} for user {user}. Look for scripts with relative paths, insecure permissions, or commands that can be manipulated via environment variables or file modifications.",
                                "location": f"crontab for user {user}",
                                "details": line,
                                "severity": "medium",
                                "exploit": "Investigate the cron entry for insecure commands, relative paths, or environment variable manipulation."
                            })
                            self.logger.warning(f"Suspicious user cron job found in crontab for user {user}: {line}")
                            found_any = True
        return found_any

    def analyze(self) -> Dict[str, Any]:
        if not self.exploitable_findings:
            return {'exploitable': [], 'ai_context': self._generate_ai_context("No cron job misconfigurations found."), "recommendations": []}
        
        summary = f"Identified {len(self.exploitable_findings)} cron job misconfigurations. Highest severity: {max([f['severity'] for f in self.exploitable_findings], key=self._severity_to_int) if self.exploitable_findings else 'none'}."
        ai_context = self._generate_ai_context(summary)
        
        return {
            'exploitable': self.exploitable_findings,
            'ai_context': ai_context,
            "recommendations": self._generate_recommendations(self.exploitable_findings)
        }

    def recommend(self) -> Dict[str, Any]:
        if not self.exploitable_findings:
            return {"action": "None", "reason": "No cron job misconfigurations found."}
        
        return self._generate_recommendations(self.exploitable_findings)

    def exploit(self) -> Dict[str, Any]:
        self.logger.info("[CronJobs] Attempting to exploit cron job misconfigurations...")
        exploitation_results = []

        if not self.exploitable_findings:
            self.logger.info("[CronJobs] No exploitable findings to attempt exploitation.")
            return {'exploited': False, 'details': []}

        for finding in self.exploitable_findings:
            self.logger.critical(f"[CronJobs] Manual intervention required for cron job exploitation: {finding['description']}")
            exploitation_results.append({
                'type': finding['type'],
                'description': finding['description'],
                'success': False,
                'output': "Automated exploitation of cron jobs is highly context-dependent and requires specific payload generation. Manual intervention is likely required.",
                'manual_command': f"Investigate the cron entry or script at {finding['location']} and inject malicious commands or modify the script to gain privilege escalation."
            })

        return {'exploited': False, 'details': exploitation_results}

