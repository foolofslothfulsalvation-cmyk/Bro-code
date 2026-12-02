# Bro-code

An encryption & decryption **communicator** for hiding messages from people
who shouldn't read them. Share a secret key (or a key dictionary) with your
recipient, encrypt your message, and send the ciphertext. Anyone without the
key can't read it.

It runs two ways — a **terminal CLI** and a **localhost web app** — and the
whole cipher is simple, deterministic, and fully documented so you can paste
this repo into an AI (e.g. ChatGPT) and have it **learn to encrypt/decrypt for
you, exactly**.

**Group mode:** each guy gets his own key via a local **key dictionary**
(label → key). An encrypted message carries the recipient's *label* in an
envelope, not the key itself — so outsiders (and their AI) can't decrypt
without the dictionary.

## Why it's "AI-teachable"

The cipher (see [`SPEC.md`](SPEC.md)) is a deterministic, step-by-step
algorithm with no randomness, salt, or external crypto libraries. Because it's
spelled out in plain language with a worked example, sending this repo to an AI
lets it follow the spec to encrypt or decrypt any message with any key — no
code execution needed.

## Quickstart — CLI

**Raw mode** (one shared key, raw ciphertext):

```bash
# Encrypt
python -m brocode encrypt --key BRO --message "Meet at 9"

# Decrypt
python -m brocode decrypt --key BRO --message "GVZKD"

# Read the message from a file / stdin
python -m brocode encrypt --key BRO -f secret.txt
python -m brocode encrypt --key BRO < secret.txt
```

**Dictionary mode** (per-guy keys, envelope output):

```bash
# Register a guy: "Josh is bro1" with key BRO
python -m brocode dict add keys.json bro1 BRO
python -m brocode dict add keys.json bro2 SECRETKEY

# See everyone in the dictionary
python -m brocode dict list keys.json

# Encrypt to a recipient's label (outputs an envelope BC1|bro1|...)
python -m brocode encrypt -d keys.json --to bro1 --message "Meet at 9"

# Decrypt an envelope (auto-detects the label, looks up the key)
python -m brocode decrypt -d keys.json --message "BC1|bro1|GVZKD..."
```

## Quickstart — web app

```bash
python -m brocode.web
```

Then open http://localhost:8000. Pick **Encrypt** or **Decrypt**, enter your
key (raw mode) or a recipient label + dictionary JSON (dict mode), and run.
Add `--host 127.0.0.1` to keep it strictly local to this machine.

## How it works

Each letter is shifted by a value taken from the key (cyclically), then mapped
through a keyed alphabet built from the key. Non-letters and letter case pass
through unchanged, so text decrypts back exactly. In group mode, the ciphertext
is wrapped in a `BC1|<label>|<ciphertext>` envelope that references the key
stored in the local dictionary. Full algorithm: [`SPEC.md`](SPEC.md).

## Teaching an AI

Send this repo (or `SPEC.md` alone) to ChatGPT and ask it to encrypt or
decrypt a message with your key using the **Bro-code cipher**. Because the
spec is deterministic and includes a worked example, the AI can apply it
directly and you can double-check its work against the CLI or web app.

## Project layout

```
brocode/
  cipher.py    # core cipher — single source of truth
  message.py   # envelope + key dictionary layer (group mode)
  cli.py       # terminal CLI
  web.py       # localhost web app
SPEC.md        # exact algorithm, for AI/human learning
tests/         # correctness tests, incl. the worked example
pyproject.toml # optional install (provides `brocode` / `brocode-web`)
```

## Security notes

- This hides messages from **casual readers**, not from a determined
  cryptanalyst. It's a learnable cipher, not military-grade crypto. Keep the
  key/dictionary secret and agree on it out-of-band.
- The **key dictionary is the secret**. Never share it with outsiders — the
  envelope only carries a label, so without the dictionary the ciphertext is
  unreadable.
- Use strong, memorable keys — more unique letters make a better keyed
  alphabet and a harder key to guess.
- The web app runs on your machine; bind to `127.0.0.1` if you don't want it
  reachable on your local network.
- Zero dependencies: standard library only, so it runs anywhere Python does.
