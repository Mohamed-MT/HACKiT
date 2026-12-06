# Setting up HACKiT's AI

HACKiT doesn't include an AI model (that keeps it free). You choose one of three options. You can switch at any time with `ai setup` inside HACKiT, `hackit ai setup` from your shell, or **AI settings** in the GUI.

HACKiT only ever uses the model to write explanations. The model has no tools and HACKiT never runs commands; you copy and run them yourself.

---

## Option 1: Ollama (free and private)

Ollama runs AI models on your own computer. Nothing is sent over the internet.

**1. Install Ollama**

```bash
curl -fsSL https://ollama.com/install.sh | sh
```

or download it from https://ollama.com/download.

**2. Start it.** The desktop app starts it automatically. Otherwise run, in a spare terminal (or tmux pane):

```bash
ollama serve
```

**3. Download a model.** Choose one that fits your memory. As a rule of thumb, 7-8B models need about 8 GB of RAM; smaller ones run on less but give weaker explanations.

```bash
ollama pull <model>      # for example: ollama pull llama3.1:8b
ollama list              # shows what you have installed
```

**4. Tell HACKiT.** Run `ai setup`, choose **Ollama**, accept the address (`http://127.0.0.1:11434`), and pick your model from the list HACKiT reads from Ollama. In the GUI: **AI settings**, provider **Ollama**, **Refresh models**, pick one, **Save**.

**5. Test.** `ai test` (GUI: **Test connection**). You should see a short "responded" message.

Notes:
- **Remote Ollama:** if Ollama runs on another computer, enter its address, for example `http://192.168.1.50:11434`. Plain `http://` is accepted only for localhost and private network addresses; use `https://` for anything else.
- **Context window:** HACKiT asks Ollama for an 8,192-token window, because Ollama's smaller default would silently cut off HACKiT's instructions. If your machine runs short of memory, lower `ollama_num_ctx` in `~/.config/hackit/config.json` (minimum 1,024; answers get less context).
- **Slow answers:** large models on CPU can take a while. Try a smaller model.

---

## Option 2: Your own API key

### Anthropic

1. Create a key in the Anthropic Console: https://console.anthropic.com (API keys).
2. Run `ai setup`, choose **Anthropic**, confirm or change the model name, then paste your key (the input is hidden).
3. Choose how to keep the key (see [Where your key lives](#where-your-key-lives)).
4. Run `ai test`.

### OpenAI and OpenAI-compatible services

Many services speak the same chat format: OpenAI, OpenRouter, Groq, LM Studio, vLLM, Google's Gemini compatibility endpoint, and others.

1. Create a key with your provider.
2. From the provider's documentation, note the **base URL** and the exact **model name**. Examples of base URLs (check your provider's docs, as they can change):

   | Service | Base URL |
   |---|---|
   | OpenAI | `https://api.openai.com/v1` |
   | OpenRouter | `https://openrouter.ai/api/v1` |
   | Groq | `https://api.groq.com/openai/v1` |
   | LM Studio (local) | `http://localhost:1234/v1` |

3. Run `ai setup`, choose **OpenAI-compatible**, enter the base URL, the model name, and your key.
4. Run `ai test`.

Plain `http://` is only accepted for `localhost`, because your key would otherwise travel unencrypted.

### Where your key lives

| Method | Stored where | Good for |
|---|---|---|
| **This session only** (default in `ai setup` and the GUI) | Process memory only; gone when HACKiT exits; never written to disk | Shared or untrusted machines |
| **Environment variable**: `ANTHROPIC_API_KEY` / `OPENAI_API_KEY` | Wherever you set it (for example your shell profile); HACKiT stores nothing | Scripts, `hackit ask` one-shots |
| **Remember on this device** | `~/.config/hackit/config.json`, plain text, mode 0600 (your user only) | Your own private machine |

If several are present, the order is: session key, then environment variable, then saved key. A key entered in the terminal is shared with the GUI when you launch it with the `gui` command, since it runs in the same session.

Never share `config.json`, and revoke any key you think has leaked. HACKiT never prints your key, writes it to logs, or includes it in error messages, and it refuses to send or save text that looks like an API key if you paste one into a question by mistake.

---

## Option 3: No AI

Choose **Knowledge base only**. HACKiT answers from its built-in knowledge base (56 verified tools), fully offline. It tells you when it is doing this.

---

## Let HACKiT know what's on your system

```bash
hackit scan        # or type: scan
```

- Reads your installed-package list and man pages only (read-only; no commands are run).
- Saves a small index to `~/.config/hackit/sysindex.json` (owner-only).
- Lets answers cover tools beyond the built-in knowledge base and quote the real man pages from your machine.
- Re-run after installing new tools. In the GUI use **Scan system**.

It never reads your home directory, shell history, SSH keys, or other personal files. With a cloud provider, only the pieces relevant to your question (matching tool descriptions and short man-page excerpts) are sent, never the whole index.

---

## Checking your setup

| Command | What it shows |
|---|---|
| `ai status` | Active provider, model, where the key comes from (never the key), scan status, guardrail state |
| `ai test` | Sends a tiny request to confirm the provider, key and model work |
| `config` | Current settings |

---

## Troubleshooting

| You see | What it means | Fix |
|---|---|---|
| *Can't reach Ollama* | Ollama isn't running, or the address is wrong | Run `ollama serve` (or open the app); check the address in `ai setup` |
| *Model not found. Pull it first with `ollama pull ...`* | The model isn't downloaded | Run the `ollama pull` command shown, then try again |
| *No Ollama model selected* | You haven't chosen one | `ollama list`, then `ai setup` |
| *The API key was rejected* | Wrong, revoked, or expired key | Re-enter it with `ai setup`; check the provider's console |
| *No API key set for ...* | Nothing is configured for this run | Run `ai setup` (session key), or set the environment variable |
| *Model or endpoint not found* | Wrong model name or base URL | Copy both exactly from your provider's docs |
| *Rate limit or quota reached* | Out of credits or too many requests | Wait, or check your plan |
| *The endpoint's response wasn't in the OpenAI chat format* | The base URL isn't a chat-completions API | Check the URL (it normally ends in `/v1`) |
| *tried to redirect the request; refusing* | The URL redirects elsewhere | Use the final URL; HACKiT won't follow redirects with your key |
| *Plain http:// is only allowed for localhost* | Safety check on keyed endpoints | Use `https://` |
| *took too long to answer* | Slow model or network | Use a smaller model, or try again |
| *AI unavailable: ... Showing the built-in knowledge base instead* | The AI call failed for the reason shown | Fix that reason; HACKiT keeps working meanwhile |
| *I've declined several requests ... AI helper is switched off* | Several requests were refused this session | Restart HACKiT |
| *That looks like an API key* | You pasted a secret into a question | Nothing was sent or saved; use `ai setup` for keys |
| GUI won't start | PyQt6 missing | `pip install 'hackit[gui]'` or `sudo apt install python3-pyqt6` |

Still stuck? Run `ai status` and open an issue with the message you see (never include your key).
