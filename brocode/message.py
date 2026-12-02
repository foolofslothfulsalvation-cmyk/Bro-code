"""Envelope + key dictionary layer for Bro-code.

This builds on the raw cipher in ``brocode.cipher`` to support a group of
guys, each with their own key, via a **key dictionary**.

Design (why it's secure):

* A key dictionary is a local file mapping **label -> key**, e.g.
  ``{"bro": "BRO", "guy2": "SECRETKEY", "guy3": "MAPLE"}``. This file stays
  on the guys' machines and is NEVER shared with the girls.
* When a guy encrypts for a recipient, he picks that recipient's **label**.
  The tool looks up the real key in the dictionary, encrypts with it, and
  the encrypted message carries a **key label** (a reference) in an envelope —
  NOT the key itself.
* The girls may see the encrypted message (with its label), but without the
  dictionary they have no key, so neither they nor their AI can decrypt it.

Envelope format (deterministic and simple to parse):

    BC1|<label>|<ciphertext>

Example: ``BC1|guy2|GVZKD...``

The first segment is a version marker (``BC1``), the second is the key label,
and the third is the raw ciphertext. Splitting on ``|`` and rejoining the tail
means the ciphertext may safely contain ``|`` characters.

See ``SPEC.md`` for the full description.
"""

import json

from .cipher import encrypt, decrypt

# Envelope version marker and field separator.
ENVELOPE_VERSION = "BC1"
ENVELOPE_SEP = "|"


def is_envelope(text: str) -> bool:
    """True if ``text`` looks like a Bro-code envelope."""
    parts = text.split(ENVELOPE_SEP)
    return len(parts) >= 3 and parts[0] == ENVELOPE_VERSION


def build_envelope(label: str, ciphertext: str) -> str:
    """Wrap a ciphertext with its key label into an envelope string."""
    return ENVELOPE_VERSION + ENVELOPE_SEP + label + ENVELOPE_SEP + ciphertext


def parse_envelope(text: str):
    """Parse an envelope into ``(label, ciphertext)``.

    Raises ``ValueError`` if the text is not a valid envelope.
    """
    parts = text.split(ENVELOPE_SEP)
    if len(parts) < 3 or parts[0] != ENVELOPE_VERSION:
        raise ValueError("Not a valid Bro-code envelope.")
    label = parts[1]
    if not label:
        raise ValueError("Envelope is missing a key label.")
    # Ciphertext is everything after the label; rejoin to survive "|" in it.
    ciphertext = ENVELOPE_SEP.join(parts[2:])
    return label, ciphertext


def load_dictionary(data) -> dict:
    """Normalize a dictionary into a ``{label: key}`` dict.

    ``data`` may be a dict or a JSON string. Labels cannot contain the
    separator character, since it is used to structure envelopes.
    """
    if isinstance(data, str):
        data = json.loads(data)
    if not isinstance(data, dict):
        raise ValueError("Dictionary must be a JSON object of label -> key.")
    result = {}
    for label, key in data.items():
        if ENVELOPE_SEP in label:
            raise ValueError("Labels cannot contain the '%s' character." % ENVELOPE_SEP)
        result[label] = key
    return result


def encrypt_message(plaintext: str, label: str, dictionary: dict) -> str:
    """Encrypt ``plaintext`` with the key for ``label`` and return an envelope."""
    if label not in dictionary:
        raise ValueError("No key for label '%s' in the dictionary." % label)
    ciphertext = encrypt(plaintext, dictionary[label])
    return build_envelope(label, ciphertext)


def decrypt_message(text: str, dictionary: dict) -> str:
    """Decrypt an envelope ``text`` using ``dictionary``.

    Raises ``ValueError`` if the text is not an envelope.
    """
    if not is_envelope(text):
        raise ValueError("Message is not a Bro-code envelope.")
    label, ciphertext = parse_envelope(text)
    if label not in dictionary:
        raise ValueError("No key for label '%s' in the dictionary." % label)
    return decrypt(ciphertext, dictionary[label])


def process(action, text, *, key=None, to_label=None, dictionary=None):
    """Unified entry point used by the CLI and the web app.

    ``action`` is ``"encrypt"`` or ``"decrypt"``.

    Encryption modes:
      * dictionary mode: pass ``to_label`` (+ ``dictionary``) -> envelope output.
      * raw mode: pass ``key`` -> raw ciphertext (no envelope, no dictionary).

    Decryption modes:
      * if ``text`` is an envelope -> use ``dictionary`` to resolve the label.
      * raw mode: pass ``key`` -> decrypt raw ciphertext directly.
    """
    if action == "encrypt":
        if to_label:
            if dictionary is None:
                raise ValueError("Provide a dictionary to encrypt to a label.")
            return encrypt_message(text, to_label, dictionary)
        if key:
            return encrypt(text, key)
        raise ValueError("Provide a key (raw mode) or a to-label + dictionary.")

    if action == "decrypt":
        if is_envelope(text):
            return decrypt_message(text, dictionary or {})
        if key:
            return decrypt(text, key)
        raise ValueError("Provide a key (raw mode) or a dictionary for envelopes.")

    raise ValueError("Unknown action: %r" % action)
