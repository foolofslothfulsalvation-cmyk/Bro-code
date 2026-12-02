"""Bro-code — an AI-teachable encryption / decryption communicator.

The cipher itself lives in ``brocode.cipher`` and is written to be the single
source of truth: deterministic, standard-library only, and commented so that
this package can be read (e.g. pasted into an AI) to learn exactly how to
encrypt and decrypt a message.
"""

from .cipher import encrypt, decrypt

__all__ = ["encrypt", "decrypt"]
__version__ = "0.1.0"
