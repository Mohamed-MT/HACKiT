<table>
  <tr>
    <td width="460">
      <img width="450" alt="HACKiT" src="https://github.com/user-attachments/assets/ff375a08-b21c-4252-b0d6-0ff7dd262a30" />
    </td>
    <td>
      <h1>HACKiT</h1>
      <p><strong>An AI-powered learning assistant for Kali Linux and authorized cybersecurity testing.</strong></p>
      <p>Ask what you want to accomplish in plain English and get clear tool recommendations, example commands, and step-by-step guidance.</p>
    </td>
  </tr>
</table>

# HACKiT

**An AI-powered learning assistant for Kali Linux and authorized cybersecurity testing.**

HACKiT helps you understand cybersecurity tools and learn how to use them through plain-English questions. Ask what you want to accomplish, and it provides explanations, suggested tools, example commands, and step-by-step guidance.

> **HACKiT is an educational assistant, not a command executor. It never runs commands on your behalf.** You review the guidance, then decide what to copy and run yourself.

## Contents

- [What HACKiT does](#what-hackit-does)
- [How it works](#how-it-works)
- [Requirements](#requirements)
- [Installation](#installation)
- [First-time setup](#first-time-setup)
- [Using HACKiT](#using-hackit)
- [Available commands](#available-commands)
- [Optional graphical interface](#optional-graphical-interface)
- [Safety and responsible use](#safety-and-responsible-use)
- [Privacy](#privacy)
- [Troubleshooting](#troubleshooting)
- [Documentation](#documentation)
- [Contributing and development](#contributing-and-development)
- [License](#license)

## What HACKiT does

HACKiT is designed for cybersecurity students, learners, and security testers working within an authorized scope.

- **Ask questions in plain English.** Describe a task or concept without needing to know which tool or command to use.
- **Learn step by step.** When AI is enabled, HACKiT can explain the purpose of a tool, prerequisites, command options, expected output, and possible next steps.
- **Use a built-in knowledge base.** Browse a curated collection of cybersecurity tools and guidance, even without an AI provider.
- **Use your preferred AI provider.** Connect a local Ollama model or your own API key for Anthropic or an OpenAI-compatible service.
- **Adapt answers to your system.** Run a read-only system scan to index installed tools and relevant manual pages.
- **Choose your interface.** Work in the interactive terminal or install the optional graphical interface.

HACKiT does not install Kali tools for you. Install the tools you want to practice with separately.

## How it works

When you ask a question, HACKiT follows this general process:

1. **Your question is checked locally.** Safety checks review the request before it is sent to an AI provider.
2. **Relevant knowledge is gathered.** HACKiT searches its built-in cybersecurity knowledge base for related tools and guidance.
3. **Your system information is considered.** If you have run `scan`, HACKiT can also use its local index of installed tools and relevant manual-page excerpts.
4. **An answer is prepared.** Your selected AI provider uses the available context to explain the topic. If AI is disabled or unavailable, HACKiT falls back to its built-in knowledge base.
5. **You review and run commands yourself.** HACKiT may show commands for you to copy, but it does not execute them.

The AI model is not given tools or direct access to your terminal.

## Requirements

- **Operating system:** Linux. HACKiT is designed primarily for Kali Linux and other Debian-based distributions.
- **Python:** 3.11 or newer.
- **AI provider (optional):** Ollama, an Anthropic API key, or an OpenAI-compatible API key and endpoint.
- **Graphical interface (optional):** PyQt6 and `markdown-it-py`.
- **Cybersecurity tools:** Install separately. HACKiT does not install or execute them.

You can use the built-in knowledge base without configuring an AI provider.

## Installation

### 1. Clone the repository

Open a terminal and run:

```bash
git clone https://github.com/Mohamed-MT/HACKiT.git
cd HACKiT
```

### 2. Run the installer

```bash
chmod +x install.sh
./install.sh
```

The installer checks your Python version and installs HACKiT. It uses `pipx` when available to keep the installation isolated. If `pipx` is unavailable, it falls back to pip with `--break-system-packages`.

During installation, you will be asked whether you want the optional graphical interface. Enter `y` to include it, or press Enter to install the terminal version only.

**Recommendation:** Use `pipx` where possible. On Kali or another externally managed Python installation, avoid installing packages directly into the system Python.

### 3. Start HACKiT

```bash
hackit
```

The first launch starts the initial setup process. You can configure an AI provider or choose to use the built-in knowledge base without AI.

### Alternative: Install manually in a virtual environment

If you prefer not to use the installer, you can create a virtual environment and install HACKiT yourself:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install .
```

To include the graphical interface:

```bash
python -m pip install '.[gui]'
```

Then launch HACKiT:

```bash
hackit
```

When using this installation method, activate the virtual environment before running HACKiT in a new terminal.

## First-time setup

HACKiT can work with or without an AI provider. Choose the option that fits your setup.

### Option 1: Ollama (local AI)

Ollama lets you run an AI model on your own computer. When the model is running locally, your questions and context stay on your machine.

1. Install Ollama from [ollama.com/download](https://ollama.com/download). On supported Linux systems, you can also use:

   ```bash
   curl -fsSL https://ollama.com/install.sh | sh
   ```

2. Start the Ollama service if it is not already running:

   ```bash
   ollama serve
   ```

3. Download a model:

   ```bash
   ollama pull llama3.1:8b
   ```

   Choose a model that your computer has enough memory to run. Larger models generally require more RAM.

4. Start HACKiT and enter:

   ```text
   ai setup
   ```

5. Select **Ollama**, confirm the server address, and choose the model you downloaded.

6. Test the connection:

   ```text
   ai test
   ```

### Option 2: Anthropic or an OpenAI-compatible provider

You can connect HACKiT to Anthropic or a service that supports the OpenAI chat-completions API.

1. Create an API key through your chosen provider.
   - [Anthropic Console](https://console.anthropic.com)
   - [OpenAI Platform](https://platform.openai.com)

2. Start HACKiT and enter:

   ```text
   ai setup
   ```

3. Choose **Anthropic** or **OpenAI-compatible**.

4. For an OpenAI-compatible provider, enter the base URL and exact model name supplied by that provider. Examples include:

   | Provider | Example base URL |
   |---|---|
   | OpenAI | `https://api.openai.com/v1` |
   | OpenRouter | `https://openrouter.ai/api/v1` |
   | Groq | `https://api.groq.com/openai/v1` |
   | LM Studio | `http://localhost:1234/v1` |

5. Enter your API key when prompted. The input is hidden.

6. Choose how HACKiT should handle the key:

   - **This session only:** Keeps the key in memory until HACKiT exits. This is the default.
   - **Environment variable:** Uses `ANTHROPIC_API_KEY` or `OPENAI_API_KEY` set in your environment.
   - **Remember on this device:** Saves the key in `~/.config/hackit/config.json` as plain text, with owner-only file permissions.

7. Test the connection:

   ```text
   ai test
   ```

Keep in mind that API usage may incur charges depending on your provider and account.

### Option 3: Use HACKiT without AI

If you do not want to configure an AI provider, choose **Knowledge base only** during setup.

HACKiT will use its built-in cybersecurity knowledge base and can still help you explore supported tools and commands. This mode works offline.

### Full AI configuration guide

For additional setup instructions, provider details, API-key storage information, and troubleshooting, see:

**[AI Setup Guide](docs/AI_SETUP.md)**

## Using HACKiT

### Start an interactive session

```bash
hackit
```

Once the `hackit>` prompt appears, ask questions in plain English:

```text
hackit> How do I discover open ports on my lab network?
hackit> What is the difference between TCP and UDP?
hackit> How can I enumerate SMB shares in my test environment?
hackit> Explain what chmod 600 does.
```

HACKiT will provide relevant explanations and, when applicable, suggest tools and commands.

### Browse the built-in knowledge base

You can explore available tools and categories without asking a question:

```text
hackit> categories
hackit> tools
hackit> tools scanning
hackit> show nmap
```

Use `build` when you want help filling in a tool's command placeholders:

```text
hackit> build nmap
```

HACKiT displays a command for you to review and copy. You are responsible for checking and running it.

### Scan your system

Run:

```bash
hackit scan
```

Or, from the interactive prompt:

```text
hackit> scan
```

The scan reads installed-package information and relevant manual pages to build a local index. It is read-only and does not execute the tools being indexed.

The index is stored under:

```text
~/.config/hackit/
```

Run the scan again after installing new tools so HACKiT can update its local information. The scan is designed for Debian-based systems.

### Run a one-time question or command

You do not have to enter the interactive session for every task. You can use commands directly from your terminal:

```bash
hackit ask "How do I enumerate SMB shares in my lab?"
hackit scan
hackit ai status
hackit tools
hackit --version
hackit --help
```

## Available commands

### Interactive commands

Enter these at the `hackit>` prompt:

| Command | Description |
|---|---|
| `help` | Display available commands. |
| `categories` | List knowledge-base categories. |
| `tools` | List all tools in the knowledge base. |
| `tools <category>` | List tools in a specific category. |
| `show <tool>` | Display details about a knowledge-base tool. |
| `build <tool>` | Fill in command placeholders and display a command to copy. |
| `scan` | Scan installed tools and relevant manual pages. |
| `status` | Show which known tools are installed. |
| `ai setup` | Configure or change your AI provider. |
| `ai status` | Display the current AI configuration status. |
| `ai test` | Test the configured AI connection. |
| `config` | Display configuration information without revealing API keys. |
| `new` | Start a fresh conversation. |
| `gui` | Open the graphical interface, if installed. |
| `exit` | Close HACKiT. |

### Terminal commands

Run these from your regular terminal:

| Command | Description |
|---|---|
| `hackit` | Start the interactive session. |
| `hackit ask "your question"` | Ask a one-time question. |
| `hackit scan` | Scan the local system. |
| `hackit ai setup` | Configure an AI provider. |
| `hackit ai status` | Check AI configuration. |
| `hackit ai test` | Test the AI connection. |
| `hackit tools` | List knowledge-base tools. |
| `hackit --help` | Display command-line help. |
| `hackit --version` | Display the installed version. |

## Optional graphical interface

HACKiT includes an optional PyQt6 graphical interface.

If you did not install it initially, activate your virtual environment if applicable and install the GUI dependencies:

```bash
python -m pip install 'hackit[gui]'
```

Launch the interface with:

```bash
hackit gui
```

The GUI provides access to the assistant, AI settings, connection testing, and system scanning. It uses the same configuration and safety controls as the terminal interface.

## Safety and responsible use

HACKiT is intended for cybersecurity education and authorized security testing only. Only assess systems you own or have explicit permission to test.

Important design and safety features include:

- **No command execution:** HACKiT does not run shell commands or give the AI model access to execution tools.
- **Request screening:** Local checks are used to refuse certain harmful requests and attempts to override the assistant's instructions.
- **Authorization reminders:** HACKiT asks for an acknowledgment before providing guidance on certain high-risk topics.
- **Output handling:** AI responses and other untrusted text are sanitized before display. Potentially destructive commands are flagged.
- **Command construction safeguards:** Values entered into the command builder are handled to reduce the risk of shell injection when commands are copied.
- **API-key protections:** Keys are not intentionally displayed in logs, status output, or error messages.

These safeguards reduce risk; they do not guarantee that every answer is safe, correct, or appropriate. Guardrails can be bypassed or changed, and AI-generated guidance can be inaccurate. Always verify commands and understand their effects before running them.


## Privacy

What leaves your computer depends on how you configure HACKiT:

| Configuration | Information sent |
|---|---|
| Built-in knowledge base only | Nothing is sent to an AI provider. |
| Local Ollama | Questions and relevant context are processed by your local Ollama service. |
| Ollama on another computer | Questions and relevant context are sent to that Ollama server over your network. |
| Hosted AI provider | Questions and relevant context are sent to the provider you configured. |

When using a hosted provider, relevant knowledge-base entries, short manual-page excerpts, and basic system information may also be included to help produce an answer.

HACKiT stores conversation history and configuration locally under `~/.config/hackit/`. History is stored with owner-only permissions. API keys are session-only by default; if you choose to save a key, it is stored as plain text in your local configuration file with owner-only permissions.

**Do not include passwords, API keys, confidential client information, or other sensitive data in your questions.** Review your AI provider's privacy and data-handling policies before sending information to a hosted service.

## Troubleshooting

If something is not working, start with:

```text
hackit> ai status
hackit> ai test
```

Common issues include:

- **Ollama is unreachable:** Make sure Ollama is installed and running, then check the address in `ai setup`.
- **Model not found:** Download the model with `ollama pull <model>` and select it in HACKiT.
- **API key rejected:** Check that the key is correct, active, and belongs to the provider you selected.
- **Incorrect endpoint or model:** Confirm the base URL and exact model name in your provider's documentation.
- **No AI configured:** Run `ai setup` or choose the built-in knowledge base.
- **GUI does not start:** Confirm that the optional GUI dependencies are installed. On some Linux systems, additional Qt system libraries may be required.

For more detailed provider-specific troubleshooting, see the [AI Setup Guide](docs/AI_SETUP.md#troubleshooting).

## Documentation

| File | Purpose |
|---|---|
| `README.md` | Project overview, installation, and usage instructions. |
| `docs/AI_SETUP.md` | Detailed AI provider setup and troubleshooting. |
| `LICENSE` | MIT license. |

## Contributing and development

Contributions, bug reports, and suggestions are welcome.

To set up a development environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e '.[dev,gui]'
```

Run the test suite:

```bash
QT_QPA_PLATFORM=offscreen python -m pytest -q
```

Optional code and dependency checks:

```bash
python -m pyflakes hackit/
bandit -r hackit/
pip-audit
```

Please keep changes consistent with HACKiT's core design: it is an educational assistant and must not execute commands.

## License

HACKiT is released under the [MIT License](LICENSE).
