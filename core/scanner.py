import os
import yaml
import importlib
from .enumerator import Enumerator
from .executor import Executor
from .validator import Validator
from .reporter import Reporter
from utils.logger import Logger
from ai.advisor import AIAgent
from utils.colors import Colors

class Scanner:
    def __init__(self, logger: Logger, executor: Executor, validator: Validator, enumerator: Enumerator, ai_agent: AIAgent, reporter: Reporter, config: dict):
        self.logger = logger
        self.executor = executor
        self.validator = validator
        self.enumerator = enumerator
        self.ai_agent = ai_agent
        self.reporter = reporter
        self.config = config
        self.modules = self._load_modules()

    def _load_modules(self):
        modules_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "modules", "linux")
        loaded_modules = {}

        TECHNIQUE_IDS = {
            "credential_hunt": 1,
            "device_nodes": 2,
            "pam_modules": 3,
            "capabilities": 4,
            "api_keys": 5,
            "file_descriptors": 6,
            "gtfo_bins": 7,
            "filesystem_acls": 8,
            "docker_socket": 9,
            "cve_checker": 10,
            "cron_jobs": 11,
            "writable_files": 12,
            "weak_credentials": 13,
            "user_namespaces": 14,
            "suid_editors": 15,
            "sudo_misconfig": 16,
            "ssh_keys": 17,
            "sensitive_files": 18,
            "race_conditions": 19,
            "package_managers": 20,
            "nfs_misconfig": 21,
            "memory_corruption": 22,
            "ld_preload": 23,
            "kernel_exploits": 24,
            "container_runtime": 25,
            "backup_tools": 26,
            "sudoedit": 27,
            "setcap_binaries": 28,
            "insecure_services": 29,
            "tty_pty": 30,
            "root_scripts": 31,
            "format_string": 32,
            "suid_shell_wrappers": 33,
            "path_hijack": 34,
            "suid_binaries": 35,
        }
        
        # FIX 1: Load all modules by default if none specified
        enabled_modules = self.config.get('enabled_modules', ["all"])
        load_all = "all" in enabled_modules
        
        if not os.path.exists(modules_dir):
            self.logger.error(f"Modules directory not found: {modules_dir}")
            return loaded_modules
        
        for filename in os.listdir(modules_dir):
            if filename.endswith(".py") and filename != "__init__.py" and filename != "base.py":
                module_name = filename[:-3]  # Remove .py extension
                
                # Skip if module not enabled (unless loading all)
                if not load_all and module_name not in enabled_modules:
                    self.logger.debug(f"Skipping module {module_name} as it is not enabled.")
                    continue
                
                try:
                    # Dynamically import the module
                    module_path = f"modules.linux.{module_name}"
                    module = importlib.import_module(module_path)
                    
                    # FIX 2: Better class name detection
                    class_name = self._find_module_class(module, module_name)
                    if not class_name:
                        self.logger.warning(f"No valid class found in module: {module_name}")
                        continue
                    
                    module_class = getattr(module, class_name)
                    
                    # Instantiate the module
                    loaded_modules[module_name] = module_class(
                        logger=self.logger,
                        executor=self.executor,
                        validator=self.validator,
                        config=self.config,
                        module_name=module_name,
                        technique_id=TECHNIQUE_IDS.get(module_name, 0) # Use specific ID or default to 0
                    )
                    self.logger.debug(f"Loaded module: {module_name}")
                    
                except ImportError as e:
                    self.logger.error(f"Import failed for {module_name}: {e}")
                except AttributeError as e:
                    self.logger.error(f"Class not found in {module_name}: {e}")
                except Exception as e:
                    self.logger.error(f"Failed to load module {module_name}: {e}")
        
        self.logger.info(f"Loaded {len(loaded_modules)} modules")
        return loaded_modules
    
    def _find_module_class(self, module, module_name: str) -> str:
        """Find the main class in a module with multiple strategies"""
        # Strategy 1: Try common naming patterns
        class_name_candidates = [
            "".join([s.capitalize() for s in module_name.split('_')]),  # suid_binaries → SuidBinaries
            module_name.replace('_', '').capitalize(),  # suid_binaries → Suidbinaries
            module_name.title().replace('_', ''),  # suid_binaries → SuidBinaries
        ]
        
        # Add LinuxModule suffix variations
        for candidate in class_name_candidates[:]:  # Copy list
            class_name_candidates.append(f"{candidate}Module")
        
        # Strategy 2: Look for classes that inherit from LinuxModule
        for attr_name in dir(module):
            attr = getattr(module, attr_name)
            if isinstance(attr, type):  # It's a class
                # Check if it's a LinuxModule subclass (but not LinuxModule itself)
                try:
                    from modules.linux.base import LinuxModule
                    if issubclass(attr, LinuxModule) and attr != LinuxModule:
                        return attr_name
                except:
                    pass
        
        # Strategy 3: Try candidate names
        for candidate in class_name_candidates:
            if hasattr(module, candidate):
                return candidate
        
        return ""
    
    def run_scan(self):
        self.logger.info(f"{Colors.BLUE}[*] Starting RootAI Privilege Escalation Scan{Colors.ENDC}")
        self.logger.info(f"{Colors.BLUE}[*] Safe Mode: {self.config.get('safe_mode', True)}{Colors.ENDC}")
        
        # Gather system info
        enumeration_results = self.enumerator.gather_system_info()
        self.reporter.add_enumeration_results(enumeration_results)
        
        # FIX 3: Use correct module interface (check() and analyze())
        all_findings = {}
        potential_vectors = []

        
        for name, module in self.modules.items():
            self.logger.info(f"{Colors.CYAN}[+] Checking {name.replace('_', ' ').title()}...{Colors.ENDC}")
            
            # FIX 4: Call check() first, then analyze()
            try:
                # Run the check
                has_findings = module.check()
                
                if has_findings:
                    # Analyze findings
                    module_results = module.analyze()
                    all_findings[name] = module_results
                    
                    # FIX 5: Use correct key name "exploitable" not "potential_vectors"
                    if module_results.get("exploitable"):
                        self.logger.info(f"{Colors.GREEN}[!] Found exploitable {name.replace('_', ' ').title()} vectors{Colors.ENDC}")
                        potential_vectors.extend(module_results["exploitable"])

                    else:
                        self.logger.info(f"{Colors.YELLOW}[-] No exploitable {name.replace('_', ' ').title()} vectors found{Colors.ENDC}")
                else:
                    self.logger.info(f"{Colors.YELLOW}[-] No {name.replace('_', ' ').title()} findings{Colors.ENDC}")
                    
            except AttributeError as e:
                self.logger.error(f"{Colors.RED}[!] Module {name} missing required methods: {e}{Colors.ENDC}")
            except Exception as e:
                self.logger.error(f"{Colors.RED}[!] Error in module {name}: {e}{Colors.ENDC}")
        
        # FIX 6: AI agent should analyze structured findings, not just vectors
        if potential_vectors:
            self.logger.info(f"{Colors.BLUE}[*] Analyzing findings with AI Advisor...{Colors.ENDC}")
            
            # Prepare comprehensive data for AI
            ai_data = {
                "system_info": enumeration_results,
                "module_findings": all_findings,
                "exploitable_vectors": potential_vectors,
                "safe_mode": self.config.get('safe_mode', True)
            }
            
            # Get AI analysis
            ai_decision = self.ai_agent.analyze_findings(ai_data)
            self.reporter.add_ai_decision(ai_decision)
            
            # Display AI insights
            self.logger.info(f"{Colors.MAGENTA}[AI] Summary: {ai_decision.get('summary', 'No summary')}{Colors.ENDC}")
            
            if ai_decision.get('top_recommendation'):
                self.logger.info(f"{Colors.MAGENTA}[AI] 🎯 Top Recommendation: {ai_decision['top_recommendation']}{Colors.ENDC}")
            
            if ai_decision.get('reasoning'):
                self.logger.info(f"{Colors.MAGENTA}[AI] Reasoning: {ai_decision['reasoning']}{Colors.ENDC}")
            
            if ai_decision.get('next_steps'):
                self.logger.info(f"{Colors.MAGENTA}[AI] Next Steps:{Colors.ENDC}")
                for step in ai_decision['next_steps']:
                    self.logger.info(f"{Colors.MAGENTA}    • {step}{Colors.ENDC}")

            # Automated exploitation attempt if safe_mode is false
            if not self.config.get('safe_mode', True):
                # Priority 1: Use AI's ranked list if available
                if ai_decision.get('ranked_exploits'):
                    self.logger.critical(f"{Colors.RED}[!!!] Safe Mode is OFF. Attempting automated exploitation based on AI's ranked list.{Colors.ENDC}")
                    exploitation_successful = False
                    for exploit_entry in ai_decision['ranked_exploits']:
                        module_name = exploit_entry.get('module')
                        exploit_details = exploit_entry.get('details')
                        exploit_reasoning = exploit_entry.get('reasoning', 'N/A')

                        if module_name and module_name in self.modules:
                            self.logger.critical(f"{Colors.RED}[!!!] Attempting exploit from {module_name} (Reasoning: {exploit_reasoning}) with details: {exploit_details}{Colors.ENDC}")
                            try:
                                module_to_exploit = self.modules[module_name]
                                if hasattr(module_to_exploit, 'exploit'):
                                    exploitation_result = module_to_exploit.exploit(exploit_details=exploit_details) # Pass details if needed
                                    if exploitation_result.get('exploited'):
                                        self.logger.critical(f"{Colors.RED}[!!!] Successfully exploited {module_name}! Details: {exploitation_result.get('details')}{Colors.ENDC}")
                                        self.reporter.add_exploitation_result(module_name, exploitation_result)
                                        exploitation_successful = True
                                        break  # Stop after first successful exploit
                                    else:
                                        self.logger.error(f"{Colors.YELLOW}[-] Automated exploitation for {module_name} failed. Details: {exploitation_result.get('details')}{Colors.ENDC}")
                                else:
                                    self.logger.error(f"{Colors.RED}[!] Chosen module {module_name} does not have an exploit() method.{Colors.ENDC}")
                            except Exception as e:
                                self.logger.error(f"{Colors.RED}[!] Error executing automated exploit for {module_name}: {e}{Colors.ENDC}")
                        else:
                            self.logger.error(f"{Colors.RED}[!] AI recommended an invalid or unloaded module for exploitation: {module_name}{Colors.ENDC}")
                    
                    if not exploitation_successful:
                        self.logger.warning(f"{Colors.YELLOW}[-] All automated exploitation attempts from AI's ranked list failed.{Colors.ENDC}")
                # Priority 2: Fallback to detected exploitable modules (no AI reliance)
                fallback_exploit_list = [name for name, module in self.modules.items() if all_findings.get(name, {}).get('exploitable') and hasattr(module, 'exploit')]
                if fallback_exploit_list:
                    self.logger.critical(f"{Colors.RED}[!!!] Falling back to detected exploitable modules. Attempting sequential exploitation.{Colors.ENDC}")
                    exploitation_successful = False
                    for module_name in fallback_exploit_list:
                        self.logger.critical(f"{Colors.RED}[!!!] Attempting exploit from detected module: {module_name}{Colors.ENDC}")
                        try:
                            module_to_exploit = self.modules[module_name]
                            exploitation_result = module_to_exploit.exploit()
                            if exploitation_result.get('exploited'):
                                self.logger.critical(f"{Colors.RED}[!!!] Successfully exploited {module_name}! Details: {exploitation_result.get('details')}{Colors.ENDC}")
                                self.reporter.add_exploitation_result(module_name, exploitation_result)
                                exploitation_successful = True
                                break  # Stop after first successful exploit
                            else:
                                self.logger.error(f"{Colors.YELLOW}[-] Automated exploitation for {module_name} failed. Details: {exploitation_result.get('details')}{Colors.ENDC}")
                        except Exception as e:
                            self.logger.error(f"{Colors.RED}[!] Error executing automated exploit for {module_name}: {e}{Colors.ENDC}")
                    
                    if not exploitation_successful:
                        self.logger.warning(f"{Colors.YELLOW}[-] All automated exploitation attempts from detected modules failed.{Colors.ENDC}")
                else:
                    self.logger.info(f"{Colors.BLUE}[*] Safe Mode is OFF, but no exploitable modules found for automated attempt.{Colors.ENDC}")
            else:
                self.logger.info(f"{Colors.BLUE}[*] Safe Mode is ON. Skipping automated exploitation.{Colors.ENDC}")

        else:
            self.logger.info(f"{Colors.BLUE}[*] No exploitable vectors found. Skipping AI analysis.{Colors.ENDC}")
            # Still generate a basic report
            ai_decision = {
                'summary': 'No exploitable findings detected',
                'recommendations': ['Continue with deeper enumeration', 'Check user privileges']
            }
            self.reporter.add_ai_decision(ai_decision)
        
        # Generate final report
        self.reporter.generate_report(all_findings, ai_decision)
        
        # Summary
        self.logger.info(f"{Colors.BLUE}[*] Scan Complete{Colors.ENDC}")
        self.logger.info(f"{Colors.BLUE}[*] Total modules checked: {len(self.modules)}{Colors.ENDC}")
        self.logger.info(f"{Colors.BLUE}[*] Exploitable vectors found: {len(potential_vectors)}{Colors.ENDC}")
        
        return {
            'findings': all_findings,
            'exploitable_vectors': potential_vectors,
            'ai_analysis': ai_decision
        }
