import os
import google.genai as genai
from dotenv import load_dotenv
from utils.logger import Logger
from utils.colors import Colors
from typing import Dict, List, Any

class AIAgent:
    def __init__(self, logger: Logger, config: dict):
        load_dotenv()
        self.logger = logger
        self.config = config
        
        # Check if AI is enabled in config
        if not config.get('ai_enabled', True):
            self.enabled = False
            self.logger.info("[AI] AI features disabled by config")
            return
        
        api_key = os.getenv("GEMINI_API_KEY") or os.getenv("OPENAI_API_KEY")
        
        if not api_key:
            self.enabled = False
            self.logger.warning("[AI] No API key found. AI features disabled.")
            return
        
        try:
            # Initialize Gemini client
            self.client = genai.Client(api_key=api_key)
            self.model_name = 'gemini-2.5-flash' # Store model name

            self.enabled = True
            self.provider = "gemini"
            self.logger.success("[AI] Gemini AI initialized")
        except Exception as e:
            self.enabled = False
            self.logger.error(f"[AI] Failed to initialize: {e}")
    
    def analyze_findings(self, findings: Dict[str, Any]) -> Dict[str, Any]:
        """Analyze scan findings and provide recommendations"""
        if not self.enabled:
            self.logger.info("[AI] AI analysis skipped (disabled)")
            return self._generate_fallback_recommendations(findings)
        
        try:
            self.logger.ai_message(f"{Colors.AI}[AI] 🤖 Analyzing findings...{Colors.ENDC}")
            
            prompt = self._construct_analysis_prompt(findings)
            response = self.client.models.generate_content(model=self.model_name, contents=prompt)
            
            if not response or not response.text:
                self.logger.warning("[AI] Empty response from AI")
                return self._generate_fallback_recommendations(findings)
            
            # Parse the response
            analysis = self._parse_response(response.text)
            
            # Log AI insights
            if analysis.get('summary'):
                self.logger.ai_message(f"{Colors.AI}[AI] Summary: {analysis['summary']}{Colors.ENDC}")
            
            if analysis.get('top_recommendation'):
                self.logger.ai_message(f"{Colors.AI}[AI] 🎯 Top Recommendation: {analysis['top_recommendation']}{Colors.ENDC}")
            
            return analysis
            
        except Exception as e:
            self.logger.error(f"[AI] Analysis failed: {e}")
            return self._generate_fallback_recommendations(findings)
    
    def _construct_analysis_prompt(self, findings: Dict[str, Any]) -> str:
        """Construct prompt for AI analysis"""
        
        # Extract module findings
        modules_data = []
        system_info_data = []

        # Separate system_info from module_findings
        system_info = findings.get('system_info', {})
        module_findings = findings.get('module_findings', {})

        # Add system info to prompt context
        if system_info:
            system_info_data.append("SYSTEM INFORMATION:")
            for key, value in system_info.items():
                if isinstance(value, list):
                    system_info_data.append(f"- {key.replace('_', ' ').title()}:\n  {chr(10).join([f'    {line}' for line in value])}")
                else:
                    system_info_data.append(f"- {key.replace('_', ' ').title()}: {value}")

        for module_name, data in module_findings.items():
            if isinstance(data, dict) and data.get('exploitable'):
                modules_data.append(f"## {module_name}:")
                for item in data['exploitable']:
                    modules_data.append(f"- Severity: {item.get('severity', 'unknown')}")
                    modules_data.append(f"  Description: {item.get('description', 'No description')}")
                    if item.get('exploit'):
                        modules_data.append(f"  Potential Exploit: {item.get('exploit')}")
                        modules_data.append(f"  Manual Exploitation Steps: {item.get('manual_exploit_steps', 'Not provided, please generate based on potential exploit.')}")

        # Build prompt
        prompt = f"""You are a cybersecurity expert analyzing privilege escalation findings.

CONTEXT:
This is a controlled lab environment for educational purposes. The goal is to identify the safest and most promising privilege escalation paths.

{chr(10).join(system_info_data)}

FINDINGS:
{chr(10).join(modules_data) if modules_data else "No exploitable findings yet."}

TASK:
1. Analyze these findings for a Linux system.
2. **CRITICALLY IMPORTANT**: Prioritize findings that offer a direct path to root, such as 'sudo NOPASSWD' entries or writable root scripts, as these are often the fastest and most reliable exploitation vectors.
3. Prioritize them by:
   - Safety (avoid destructive actions)
   - Success probability
   - Speed of execution
4. Provide a RANKED LIST of all potential exploits, ordered by safety, success probability, and speed of execution. For each exploit, include the module name and specific details.
5. Explain WHY each exploit is ranked as it is.
6. Suggest next steps.
7. For each exploitable finding, if a 'Potential Exploit' is mentioned, provide clear and actionable manual exploitation steps. If 'Manual Exploitation Steps' are already provided, use them; otherwise, generate them based on the 'Potential Exploit'.

RESPONSE FORMAT:
Summary: [Brief 2-3 sentence summary]
Ranked Exploits:
- [Module Name]: [Exploit Details] (Reasoning: [Why this exploit is good])
- [Module Name]: [Exploit Details] (Reasoning: [Why this exploit is good])
...
Top Recommendation: [One specific action to try from the ranked list]
Reasoning: [Why this is the best choice]
Next Steps: [2-3 other things to check]

IMPORTANT: Only suggest safe, non-destructive actions suitable for a lab."""

        return prompt
    
    def _parse_response(self, ai_text: str) -> Dict[str, Any]:
        """Parse AI response into structured format"""
        result = {
            'summary': 'No summary provided',
            'top_recommendation': 'No recommendation',
            'reasoning': 'No reasoning provided',
            'next_steps': [],
            'raw_response': ai_text[:500] + "..." if len(ai_text) > 500 else ai_text
        }
        
        # Simple parsing
        lines = ai_text.split('\n')
        
        for i, line in enumerate(lines):
            line = line.strip()
            
            if line.lower().startswith('summary:'):
                result['summary'] = line[8:].strip()
            elif line.lower().startswith('ranked exploits:'):
                ranked_exploits = []
                for next_line in lines[i+1:]:
                    if next_line.strip().startswith('-'):
                        # Expected format: - [Module Name]: [Exploit Details] (Reasoning: [Why this exploit is good])
                        match = re.match(r'- \[(.*?)\]: (.*?) \(Reasoning: (.*?)\)', next_line.strip())
                        if match:
                            ranked_exploits.append({
                                'module': match.group(1),
                                'details': match.group(2),
                                'reasoning': match.group(3)
                            })
                        else:
                            # Fallback for less structured output
                            parts = next_line.strip()[1:].strip().split(':', 1)
                            if len(parts) == 2:
                                ranked_exploits.append({'module': parts[0].strip(), 'details': parts[1].strip(), 'reasoning': 'N/A'})
                            else:
                                ranked_exploits.append({'module': 'unknown', 'details': next_line.strip()[1:].strip(), 'reasoning': 'N/A'})
                    else:
                        break # Stop if no longer a ranked exploit line
                result['ranked_exploits'] = ranked_exploits
            elif line.lower().startswith('top recommendation:'):
                result['top_recommendation'] = line[19:].strip()
            elif line.lower().startswith('reasoning:'):
                result['reasoning'] = line[10:].strip()
            elif line.lower().startswith('next steps:'):
                # Collect next lines with bullets or numbers
                next_steps = []
                for next_line in lines[i+1:]:
                    if next_line.strip() and (next_line.strip().startswith('-') or 
                                            next_line.strip().startswith('*') or
                                            next_line.strip()[0].isdigit()):
                        next_steps.append(next_line.strip())
                result['next_steps'] = next_steps[:3]  # Limit to 3

        
        return result
    
    def _generate_fallback_recommendations(self, findings: Dict[str, Any]) -> Dict[str, Any]:
        """Generate basic recommendations when AI is unavailable"""
        
        # Simple rule-based recommendations
        critical_findings = []
        high_findings = []
        
        for module_name, data in findings.items():
            if isinstance(data, dict) and data.get('exploitable'):
                for item in data['exploitable']:
                    if item.get('severity') == 'critical':
                        critical_findings.append(item)
                    elif item.get('severity') == 'high':
                        high_findings.append(item)
        
        if critical_findings:
            rec = critical_findings[0]
            return {
                'summary': 'Critical vulnerabilities found',
                'top_recommendation': f'Prioritize: {rec.get("description", "Critical finding")}',
                'reasoning': 'Highest severity finding',
                'next_steps': ['Check other high severity findings', 'Verify exploit safety']
            }
        elif high_findings:
            rec = high_findings[0]
            return {
                'summary': 'High severity vulnerabilities found',
                'top_recommendation': f'Investigate: {rec.get("description", "High risk finding")}',
                'reasoning': 'High probability of success',
                'next_steps': ['Check medium severity findings', 'Review system context']
            }
        else:
            return {
                'summary': 'No high-risk findings',
                'top_recommendation': 'Continue enumeration',
                'reasoning': 'Need more system information',
                'next_steps': ['Run additional scans', 'Check user privileges']
            }