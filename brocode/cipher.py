"""Bro-code Cipher — the core encryption / decryption algorithm.

This module is the SINGLE SOURCE OF TRUTH for the Bro-code cipher. It uses only
the Python standard library and every step is commented, so this file can be
read (for example pasted into an AI) to learn exactly how to encrypt and
decrypt a message.

The full algorithm in plain language is in ``SPEC.md``. The short version:

* The key is a secret word shared by the sender and recipient.
* A 26-letter "keyed alphabet" is built from the key.
* Each letter of the message is shifted by a value taken from the key
  (cyclically), then mapped through the keyed alphabet.
* Non-letters (spaces, punctuation, digits) are passed through unchanged, so
  the encrypted text keeps its shape and decrypts back to the exact message.
* The case (upper/lower) of each letter is preserved, so text round-trips
  exactly.
* The whole thing is deterministic: the same message + key always gives the
  same output. No randomness, no salt, no IV.
"""

from string import ascii_uppercase

# The alphabet. Index = letter position: A=0, B=1, ... Z=25.
ALPHABET = ascii_uppercase


def _normalize_key(key: str) -> str:
    """Return the key as uppercase A-Z letters only.

    Duplicates are kept: the key is used cyclically, so repeating letters are
    intentional.
    """
    return "".join(ch for ch in key.upper() if ch in ALPHABET)


def _build_keyed_alphabet(key: str) -> str:
    """Build the keyed alphabet S — a permutation of A-Z.

    Steps:
      1. Take the normalized key and keep each letter once, in order.
      2. Append the remaining letters of the alphabet (A-Z) that are not
         already present, in alphabetical order.

    Example: key "BRO" -> "BRO" + (A,C,D,...,Z without B,R,O)
             = "BROACDEFGHIJKLMNPQSTUVWXYZ"
    """
    ordered = []
    for ch in _normalize_key(key):
        if ch not in ordered:
            ordered.append(ch)
    for ch in ALPHABET:
        if ch not in ordered:
            ordered.append(ch)
    return "".join(ordered)


def encrypt(plaintext: str, key: str) -> str:
    """Encrypt ``plaintext`` with ``key`` using the Bro-code cipher.

    For each character at position ``i`` (counting every character, including
    non-letters):

      * if it is NOT a letter A-Z: copy it unchanged.
      * if it IS a letter:
          p = its alphabet index (A=0 ... Z=25)
          k = alphabet index of the key letter at position ``i mod len(key)``
          v = (p + k) % 26
          cipher_letter = S[v]   where S is the keyed alphabet
          output cipher_letter with the same case as the original letter.

    Returns the ciphertext. Non-letters and letter case are preserved.
    """
    keyed = _build_keyed_alphabet(key)
    norm_key = _normalize_key(key)
    if not norm_key:
        raise ValueError("Key must contain at least one letter (A-Z).")

    out = []
    for i, ch in enumerate(plaintext):
        upper = ch.upper()
        if upper in ALPHABET:
            p = ALPHABET.index(upper)
            k = ALPHABET.index(norm_key[i % len(norm_key)])
            v = (p + k) % 26
            cipher_letter = keyed[v]
            # Preserve the original case of the plaintext letter.
            out.append(cipher_letter.lower() if ch.islower() else cipher_letter)
        else:
            # Spaces, punctuation, digits: pass through unchanged.
            out.append(ch)
    return "".join(out)


def decrypt(ciphertext: str, key: str) -> str:
    """Decrypt ``ciphertext`` with ``key`` (inverse of ``encrypt``).

    For each character at position ``i``:

      * if it is NOT a letter A-Z: copy it unchanged.
      * if it IS a letter:
          v = index of the ciphertext letter within the keyed alphabet S
          k = alphabet index of the key letter at position ``i mod len(key)``
          p = (v - k) % 26
          plain_letter = ALPHABET[p]
          output plain_letter with the same case as the ciphertext letter.

    Because non-letters are copied in the same positions as in encryption,
    letter positions line up and the key indexing stays consistent. The case
    of each ciphertext letter carries back the original plaintext case.
    """
    keyed = _build_keyed_alphabet(key)
    norm_key = _normalize_key(key)
    if not norm_key:
        raise ValueError("Key must contain at least one letter (A-Z).")

    out = []
    for i, ch in enumerate(ciphertext):
        upper = ch.upper()
        if upper in ALPHABET:
            v = keyed.index(upper)
            k = ALPHABET.index(norm_key[i % len(norm_key)])
            p = (v - k) % 26
            plain_letter = ALPHABET[p]
            # Restore the case from the ciphertext letter.
            out.append(plain_letter.lower() if ch.islower() else plain_letter)
        else:
            out.append(ch)
    return "".join(out)
