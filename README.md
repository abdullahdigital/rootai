# RootAI: Autonomous Privilege Escalation Intelligence Framework

## Project Goal
RootAI is an AI-powered autonomous privilege escalation assessment framework designed for controlled lab environments (VulnHub, TryHackMe, HackTheBox Academy-style VMs). It aims to enumerate Linux privilege escalation vectors, decide the best escalation paths using an AI agent, and attempt ONLY SAFE, LAB-APPROPRIATE actions.

## Core Requirements

### 1. Entrypoint
The framework is started using a single command: `python3 run.py`. This script loads configuration, environment variables, initializes logging, and then starts the scan.

### 2. AI Brain
RootAI utilizes an AI agent (via OpenAI API) as its decision engine. The AI does not blindly exploit but instead:
- Analyzes enumeration results.
- Ranks likely privilege escalation vectors.
- Explains *why* each vector is promising.
- Chooses next checks based on results.

AI prompts are transparent and logged for review.

### 3. Terminal Output
Every module provides clear terminal output, detailing:
- What technique is being checked.
- Why it matters.
- What was found.
- Whether it is exploitable or not.
- If skipped, an explanation of why.

**Example Output:**
```
[+] Checking SUID binaries...
[!] Found SUID: /usr/bin/find
[AI] GTFOBins indicates possible shell escape
[-] Execution skipped (safe mode)
```

### 4. Linux Techniques (Detection-First)
RootAI implements detection and analysis modules for various Linux privilege escalation categories. Execution of exploits is **OFF by default** and controlled via `config.yaml` (`safe_mode: true`).

Implemented detection modules include (but are not limited to):
- SUID/SGID binaries
- World-writable files/directories
- Sudo misconfigurations
- Kernel version vulnerability mapping (detection only, no auto-exploitation)
- Cron jobs
- Docker socket exposure
- GTFOBins correlation

### 5. Architecture
RootAI follows a clean Python architecture:
- `core/`: Contains orchestrator (`scanner.py`), system info gatherer (`enumerator.py`), safe command runner (`executor.py`), safety checker (`validator.py`), and reporter (`reporter.py`).
- `modules/linux/`: One file per technique, each exposing `check()`, `analyze()`, and `recommend()` methods.
- `ai/`: AI decision logic (`advisor.py`) and prompt templates (`prompts/`).
- `utils/`: Logging, helpers, and terminal coloring utilities.

### 6. Configuration
- `.env`: For API keys (e.g., `OPENAI_API_KEY`).
- `config.yaml`: For `safe_mode`, `verbosity`, and `enabled_modules` settings.

## Safety Model
RootAI is designed with safety as a paramount concern for lab environments. It operates in a detection-first mode, with exploitation actions explicitly disabled by default (`safe_mode: true` in `config.yaml`). The AI agent is instructed to only recommend and attempt safe, lab-appropriate actions, avoiding any destructive or irreversible operations. All actions are logged and transparently displayed in the terminal.

## Installation and Setup

To get RootAI up and running, follow these steps:

1.  **Clone the Repository:**
    ```bash
    git clone https://github.com/abdullahdigital/rootai
    cd rootai
    ```

2.  **Create and Activate a Virtual Environment:**
    ```bash
    python3 -m venv venv
    source venv/bin/activate  # On Windows, use `.\venv\Scripts\activate`
    ```

3.  **Install Dependencies:**
    ```bash
    pip install -r requirements.txt
    ```

4.  **Configure API Key:**
    Copy the example environment file and replace `"YOUR_GEMINI_API_KEY"` with your actual Gemini API key:
    ```bash
    cp .env.example .env
    # Open .env and set:
    # GEMINI_API_KEY="YOUR_GEMINI_API_KEY"
    ```

5.  **Run the Framework:**
    ```bash
    python3 run.py
    ```

## Demo Workflow
1.  **Setup:** Ensure Python 3 and required dependencies are installed. Copy `.env.example` to `.env` and add your OpenAI API key. Review `config.yaml` to enable/disable modules and set `safe_mode`.
2.  **Run:** Execute `python3 run.py` from the project root.
3.  **Observe:** Watch the terminal output as RootAI enumerates, analyzes, and consults its AI brain for potential escalation paths.
4.  **Review:** Examine the final report for a summary of findings and AI recommendations.

---

⚠️ **Important Usage Notice:**

This project is intended for educational and authorized security research only. Unauthorized use against systems you do not own or have permission to test is illegal.

Commercial use, including use in paid security services, training programs, internal corporate tooling, or revenue-generating activities, requires a separate paid license from the author.
