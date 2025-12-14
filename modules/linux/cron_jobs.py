from modules.linux.base import LinuxModule
from utils.logger import Logger
from core.executor import Executor
from core.validator import Validator
from typing import Dict, Any, List
import os

class CronJobs(LinuxModule):
    def __init__(self, logger: Logger, executor: Executor, validator: Validator, config: Dict[str, Any]):
        super().__init__(
            logger=logger,
            executor=executor,
            validator=validator,
            config=config,
            module_name="CronJobs",
            technique_id=10, # Continuing from technique_id 9 for setcap_binaries.py
            description="Scan for misconfigured or exploitable cron jobs (system-wide and user-specific) that can lead to privilege escalation."
        )
        self.findings: List[Dict[str, Any]] = []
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
            output = self.executor.execute_safe_command(command)

            if output.get("stdout"):
                for line in output["stdout"].splitlines():
                    if "-rwxrwxrwx" in line or "-rwxr-xr-x" in line and "root" in line:
                        # Heuristic: world-writable or root-owned executable script in cron dir
                        self._log_finding(
                            cron_type="system",
                            location=cron_dir,
                            details=line,
                            severity="high"
                        )
                        found_any = True

        # Check user crontabs
        command_users = "getent passwd | cut -d: -f1"
        users_output = self.executor.execute_safe_command(command_users)
        if users_output.get("stdout"):
            users = users_output["stdout"].strip().splitlines()
            for user in users:
                # Avoid checking system users that typically don't have crontabs
                if user in ["root", "daemon", "bin", "sys", "sync", "games", "man", "lp", "mail", "news", "uucp", "proxy", "www-data", "backup", "list", "irc", "gnats", "nobody", "systemd-timesync", "systemd-network", "systemd-resolve", "systemd-bus-proxy", "_apt", "messagebus", "usbmux", "dnsmasq", "rtkit", "pulse", "saned", "avahi", "colord", "hplip", "geoclue", "gdm", "speech-dispatcher", "whoopsie", "kernoops", "syslog", "_ssh", "sshd"]:
                    continue

                command_crontab = f"crontab -l -u {user}"
                crontab_output = self.executor.execute_safe_command(command_crontab)
                if crontab_output.get("stdout") and "no crontab for" not in crontab_output["stdout"]:
                    for line in crontab_output["stdout"].splitlines():
                        if line.strip() and not line.strip().startswith("#"):
                            # Heuristic: any active user crontab entry is worth investigating
                            self._log_finding(
                                cron_type="user",
                                location=f"crontab for user {user}",
                                details=line,
                                severity="medium"
                            )
                            found_any = True
        return found_any

    def analyze(self) -> Dict[str, Any]:
        self.logger.info("Analyzing collected cron job findings...")
        analysis_results = {
            "exploitable": False,
            "ai_context": "",
            "recommendations": []
        }

        if not self.findings:
            analysis_results["ai_context"] = self._generate_ai_context(
                f"No suspicious cron jobs found on the system."
            )
            return analysis_results

        exploitable_found = False
        for finding in self.findings:
            exploit_suggestion = ""
            if finding["cron_type"] == "system" and finding["severity"] == "high":
                exploit_suggestion = f"The system cron job entry '{finding['details']}' in '{finding['location']}' is highly suspicious (e.g., root-owned executable with broad permissions). This could be a target for modification to execute arbitrary commands as root. Investigate the script being executed and its permissions."
                exploitable_found = True
            elif finding["cron_type"] == "user" and finding["severity"] == "medium":
                exploit_suggestion = f"The user cron job entry '{finding['details']}' for '{finding['location']}' should be investigated. Look for scripts with relative paths, insecure permissions, or commands that can be manipulated via environment variables or file modifications."

            self.exploitable_findings.append({
                "type": "Cron Job Misconfiguration",
                "severity": finding["severity"],
                "description": f"Suspicious cron job entry found: {finding['details']} in {finding['location']}.",
                "exploit": exploit_suggestion,
                "confidence": "high" if finding["severity"] == "high" else "medium"
            })

        analysis_results["exploitable"] = exploitable_found
        analysis_results["ai_context"] = self._generate_ai_context(
            f"Identified {len(self.exploitable_findings)} potentially exploitable cron jobs. "
            f"Highest severity: {max([f['severity'] for f in self.exploitable_findings], key=self._severity_to_int) if self.exploitable_findings else 'none'}."
        )
        analysis_results["recommendations"] = self._generate_recommendations(self.exploitable_findings)
        return analysis_results

    def recommend(self) -> Dict[str, Any]:
        if not self.exploitable_findings:
            return {'action': 'monitor', 'reason': 'No immediately exploitable cron jobs found.'}

        high_findings = [f for f in self.exploitable_findings if f['severity'] == 'high']

        if high_findings:
            target_finding = high_findings[0]
            return {
                'action': 'exploit',
                'target': f"Cron Job: {target_finding['description']}",
                'technique': target_finding['exploit'],
                'confidence': 'high',
                'safe_mode_allowed': False # Exploiting cron jobs can be destructive
            }
        else:
            medium_findings = [f for f in self.exploitable_findings if f['severity'] == 'medium']
            if medium_findings:
                target_finding = medium_findings[0]
                return {
                    'action': 'investigate',
                    'target': f"Cron Job: {target_finding['description']}",
                    'technique': target_finding['exploit'],
                    'confidence': 'medium',
                    'safe_mode_allowed': True # Investigation is safe
                }

        return {'action': 'monitor', 'reason': 'Low severity cron job findings only.'}

    def _log_finding(self, cron_type: str, location: str, details: str, severity: str) -> None:
        if severity == "high":
            self.logger.critical(f"Potentially exploitable system cron job found in {location}: {details}")
        elif severity == "medium":
            self.logger.warning(f"Suspicious user cron job found in {location}: {details}")

        self.findings.append({
            "cron_type": cron_type,
            "location": location,
            "details": details,
            "severity": severity
        })

    def _severity_to_int(self, severity: str) -> int:
        return {"low": 0, "medium": 1, "high": 2, "critical": 3}.get(severity.lower(), -1)
