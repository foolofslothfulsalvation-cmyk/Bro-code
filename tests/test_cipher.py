"""Correctness tests for the Bro-code cipher (standard library only).

Run with:
    python -m unittest discover -s tests -v
"""

import unittest

from brocode.cipher import encrypt, decrypt, _build_keyed_alphabet
from brocode.message import (
    process, load_dictionary, is_envelope, parse_envelope,
    encrypt_message, decrypt_message, build_envelope,
)


class BroCodeCipherTests(unittest.TestCase):
    def test_keyed_alphabet(self):
        # B,R,O kept in order, then the rest of the alphabet.
        self.assertEqual(
            _build_keyed_alphabet("BRO"), "BROACDEFGHIJKLMNPQSTUVWXYZ"
        )

    def test_worked_example(self):
        # The example documented in SPEC.md.
        self.assertEqual(encrypt("HELLO", "BRO"), "GVZKD")
        self.assertEqual(decrypt("GVZKD", "BRO"), "HELLO")

    def test_roundtrip_preserves_nonletters_and_case(self):
        msg = "Meet at 9pm, bro!"
        self.assertEqual(decrypt(encrypt(msg, "GUYS"), "GUYS"), msg)

    def test_roundtrip_long_message(self):
        msg = "The eagle flies at midnight; bring the map and stay quiet."
        for key in ("BRO", "GUYS", "SECRET", "X"):
            self.assertEqual(decrypt(encrypt(msg, key), key), msg)

    def test_case_is_preserved_exactly(self):
        msg = "Mixed Case Text 123!"
        ct = encrypt(msg, "KEY")
        self.assertEqual(decrypt(ct, "KEY"), msg)
        # The case pattern of the ciphertext matches the plaintext.
        self.assertEqual(
            [c.islower() for c in ct if c.isalpha()],
            [c.islower() for c in msg if c.isalpha()],
        )

    def test_deterministic(self):
        self.assertEqual(encrypt("Attack at dawn", "KEY"), encrypt("Attack at dawn", "KEY"))

    def test_lowercase_matches_uppercase(self):
        # The math is case-insensitive: lowercase input produces the same
        # letters as the uppercase version, just lowercase.
        self.assertEqual(
            encrypt("hello", "bro"),
            encrypt("HELLO", "BRO").lower(),
        )

    def test_wrong_key_does_not_recover(self):
        self.assertNotEqual(decrypt("GVZKD", "NOPE"), "HELLO")

    def test_nonletters_pass_through(self):
        # Spaces/punctuation are untouched in the ciphertext.
        ct = encrypt("a b, c!", "K")
        # "a b, c!" -> indices: 0=a 1=' ' 2=b 3=',' 4=' ' 5=c 6=!
        self.assertEqual(ct[1], " ")
        self.assertEqual(ct[3], ",")
        self.assertEqual(ct[4], " ")
        self.assertEqual(ct[6], "!")
        # And roundtrip preserves them.
        self.assertEqual(decrypt(ct, "K"), "a b, c!")


class EnvelopeAndDictionaryTests(unittest.TestCase):
    def setUp(self):
        self.dictionary = load_dictionary('{"bro": "BRO", "guy2": "SECRETKEY"}')

    def test_envelope_format(self):
        env = build_envelope("guy2", "GVZKD")
        self.assertEqual(env, "BC1|guy2|GVZKD")
        self.assertTrue(is_envelope(env))
        label, ct = parse_envelope(env)
        self.assertEqual(label, "guy2")
        self.assertEqual(ct, "GVZKD")

    def test_envelope_survives_separator_in_ciphertext(self):
        # Ciphertext may contain "|"; it must be rejoined on parse.
        ct = "AB|CD|EF"
        env = build_envelope("bro", ct)
        self.assertTrue(is_envelope(env))
        label, parsed = parse_envelope(env)
        self.assertEqual(label, "bro")
        self.assertEqual(parsed, ct)

    def test_encrypt_message_uses_label_key(self):
        env = encrypt_message("HELLO", "guy2", self.dictionary)
        self.assertTrue(is_envelope(env))
        self.assertEqual(env, "BC1|guy2|" + encrypt("HELLO", "SECRETKEY"))

    def test_decrypt_message_roundtrip(self):
        for label in ("bro", "guy2"):
            env = encrypt_message("Secret plan, meet 9pm!", label, self.dictionary)
            self.assertEqual(decrypt_message(env, self.dictionary), "Secret plan, meet 9pm!")

    def test_decrypt_message_wrong_dictionary_fails(self):
        env = encrypt_message("HELLO", "bro", self.dictionary)
        other = {"guy2": "SECRETKEY"}  # no "bro"
        with self.assertRaises(ValueError):
            decrypt_message(env, other)

    def test_process_raw_encrypt_decrypt(self):
        ct = process("encrypt", "Meet at 9", key="BRO")
        self.assertEqual(process("decrypt", ct, key="BRO"), "Meet at 9")

    def test_process_dictionary_roundtrip(self):
        env = process("encrypt", "Meet at 9", to_label="guy2", dictionary=self.dictionary)
        self.assertTrue(is_envelope(env))
        self.assertEqual(process("decrypt", env, dictionary=self.dictionary), "Meet at 9")

    def test_process_encrypt_needs_mode(self):
        with self.assertRaises(ValueError):
            process("encrypt", "Meet at 9")

    def test_process_decrypt_envelope_needs_dictionary(self):
        env = build_envelope("bro", "GVZKD")
        with self.assertRaises(ValueError):
            process("decrypt", env, dictionary={})


if __name__ == "__main__":
    unittest.main()
