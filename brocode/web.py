"""Localhost web app for Bro-code.

Run:
    python -m brocode.web [--host 0.0.0.0] [--port 8000]

Then open http://localhost:8000 in a browser. Bind with ``--host 127.0.0.1``
to keep it strictly local to this machine.

Supports both raw mode (one shared key) and dictionary mode (a local JSON
key dictionary mapping labels to per-guy keys). The app is stateless and
private: messages are processed in memory and nothing is logged or stored.
"""

import argparse
import json
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import parse_qs

from .message import process, load_dictionary, is_envelope

HTML = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Bro-code</title>
<style>
  :root { color-scheme: light dark; }
  * { box-sizing: border-box; }
  body {
    margin: 0; padding: 2rem 1rem;
    font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
    background: #0f1220; color: #e8eaf2;
    display: flex; justify-content: center;
  }
  .card {
    width: 100%; max-width: 620px;
    background: #1a1f33; border: 1px solid #2b3150;
    border-radius: 14px; padding: 1.5rem;
    box-shadow: 0 10px 30px rgba(0,0,0,.35);
  }
  h1 { margin: 0 0 .25rem; font-size: 1.5rem; }
  .sub { margin: 0 0 1.25rem; color: #9aa0bd; font-size: .9rem; }
  label { display: block; font-size: .8rem; color: #aeb4d4; margin: .9rem 0 .3rem; }
  input[type=text], textarea {
    width: 100%; padding: .6rem .7rem; border-radius: 8px;
    border: 1px solid #2b3150; background: #12162a; color: #e8eaf2;
    font: inherit; resize: vertical;
  }
  input[type=text]:focus, textarea:focus { outline: 2px solid #4f6bff; border-color: transparent; }
  textarea { font-family: ui-monospace, Menlo, Consolas, monospace; font-size: .85rem; }
  .row { display: flex; gap: .6rem; flex-wrap: wrap; }
  .row > div { flex: 1; min-width: 140px; }
  .modes { display: flex; gap: 1.2rem; margin: .6rem 0 .2rem; }
  .modes label { display: flex; align-items: center; gap: .4rem; margin: 0; font-size: .9rem; color: #e8eaf2; cursor: pointer; }
  .actions { display: flex; gap: .5rem; margin: .7rem 0; flex-wrap: wrap; }
  button {
    padding: .55rem .9rem; border-radius: 8px; border: 1px solid #2b3150;
    background: #232a48; color: #e8eaf2; font: inherit; cursor: pointer;
  }
  button:hover { background: #2c3560; }
  button.primary { background: #4f6bff; border-color: #4f6bff; }
  button.primary:hover { background: #5f7bff; }
  textarea#result { background: #0c0f1d; }
  .status { min-height: 1.1rem; font-size: .8rem; color: #8b91b5; margin: .6rem 0 0; }
  .note { margin-top: 1rem; font-size: .75rem; color: #6f75a0; line-height: 1.4; }
  .hint { font-size: .72rem; color: #6f75a0; margin: .2rem 0 0; }
  details { margin-top: .4rem; }
  summary { cursor: pointer; font-size: .8rem; color: #aeb4d4; }
</style>
</head>
<body>
  <div class="card">
    <h1>Bro-code</h1>
    <p class="sub">Encrypt &amp; decrypt messages so others can't read them.</p>

    <div class="modes">
      <label><input type="radio" name="mode" value="encrypt" checked> Encrypt</label>
      <label><input type="radio" name="mode" value="decrypt"> Decrypt</label>
    </div>

    <div class="row">
      <div>
        <label for="key">Key (raw mode)</label>
        <input id="key" type="text" placeholder="e.g. BRO" autocomplete="off" autocapitalize="characters">
      </div>
      <div>
        <label for="to">Recipient label (dict mode)</label>
        <input id="to" type="text" placeholder="e.g. guy2" autocomplete="off" autocapitalize="off">
      </div>
    </div>

    <details>
      <summary>Key dictionary (dict mode) — label → key JSON</summary>
      <textarea id="dict" rows="3" placeholder='{"bro": "BRO", "guy2": "SECRETKEY"}'></textarea>
      <p class="hint">Stays on your machine. The girls don't have it, so they can't decrypt.</p>
    </details>

    <label for="text">Message</label>
    <textarea id="text" rows="3" placeholder="Type your message..."></textarea>

    <div class="actions">
      <button id="run" class="primary">Run</button>
      <button id="useResult" type="button">Use result as input</button>
      <button id="clear" type="button">Clear</button>
    </div>

    <label for="result">Result</label>
    <textarea id="result" rows="3" readonly placeholder="Result appears here..."></textarea>

    <div class="actions">
      <button id="copy" type="button">Copy result</button>
    </div>

    <p id="status" class="status"></p>
    <p class="note">Share the same key/dictionary with your recipient. To let an AI
    encrypt/decrypt for you, send it this repo and ask it to follow SPEC.md.</p>
  </div>

<script>
  const $ = (id) => document.getElementById(id);

  async function run() {
    const body = new URLSearchParams({
      action: document.querySelector('input[name=mode]:checked').value,
      key: $('key').value,
      to: $('to').value,
      dict: $('dict').value,
      text: $('text').value,
    });
    $('status').textContent = 'Working...';
    try {
      const res = await fetch('/run', { method: 'POST', body });
      const data = await res.json();
      if (data.ok) {
        $('result').value = data.result;
        $('status').textContent = '';
      } else {
        $('status').textContent = 'Error: ' + data.error;
      }
    } catch (e) {
      $('status').textContent = 'Error: ' + e;
    }
  }

  $('run').addEventListener('click', run);

  $('copy').addEventListener('click', async () => {
    const v = $('result').value;
    if (!v) return;
    try { await navigator.clipboard.writeText(v); }
    catch { $('result').select(); document.execCommand('copy'); }
    $('status').textContent = 'Copied.';
    setTimeout(() => { if ($('status').textContent === 'Copied.') $('status').textContent = ''; }, 1500);
  });

  $('useResult').addEventListener('click', () => {
    if (!$('result').value) return;
    $('text').value = $('result').value;
    const other = document.querySelector('input[name=mode]:checked').value === 'encrypt' ? 'decrypt' : 'encrypt';
    document.querySelector('input[name=mode][value=' + other + ']').checked = true;
    $('status').textContent = 'Moved result into the message and switched to ' + other + '.';
  });

  $('clear').addEventListener('click', () => {
    $('text').value = ''; $('result').value = ''; $('status').textContent = '';
  });

  document.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') run();
  });
</script>
</body>
</html>
"""


class BroCodeHandler(BaseHTTPRequestHandler):
    """Handle the single-page app and the encrypt/decrypt endpoint."""

    def _send(self, body: bytes, content_type: str, status: int = 200):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):  # noqa: N802 - required method name
        if self.path in ("/", "/index.html"):
            self._send(HTML.encode("utf-8"), "text/html; charset=utf-8")
        else:
            self.send_error(404)

    def do_POST(self):  # noqa: N802 - required method name
        if self.path != "/run":
            self.send_error(404)
            return
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length).decode("utf-8", "replace")
        form = parse_qs(body)
        action = (form.get("action") or [""])[0]
        key = (form.get("key") or [""])[0]
        to_label = (form.get("to") or [""])[0]
        dict_text = (form.get("dict") or [""])[0]
        text = (form.get("text") or [""])[0]

        dictionary = None
        if dict_text.strip():
            try:
                dictionary = load_dictionary(dict_text)
            except Exception as exc:
                payload = {"ok": False, "error": "Bad dictionary JSON: %s" % exc}
                self._send(json.dumps(payload).encode("utf-8"), "application/json; charset=utf-8")
                return

        try:
            result = process(
                action, text,
                key=key or None,
                to_label=to_label or None,
                dictionary=dictionary,
            )
            payload = {"ok": True, "result": result}
        except Exception as exc:  # surface a clean error to the UI
            payload = {"ok": False, "error": str(exc)}

        self._send(json.dumps(payload).encode("utf-8"), "application/json; charset=utf-8")

    def log_message(self, *args):
        # Keep things private: don't log request lines to stdout/stderr.
        pass


def main(argv=None):
    parser = argparse.ArgumentParser(prog="brocode-web", description="Bro-code localhost web app")
    parser.add_argument("--host", default="0.0.0.0", help="bind address (default 0.0.0.0)")
    parser.add_argument("--port", type=int, default=8000, help="port (default 8000)")
    args = parser.parse_args(argv)

    server = HTTPServer((args.host, args.port), BroCodeHandler)
    print("Bro-code running on http://%s:%d" % (args.host, args.port))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
