# Bro-code Cipher — Specification

This document describes the Bro-code cipher **exactly**. It is the canonical
description that an AI (or a person) can learn from to encrypt and decrypt
messages **without running any code**. The reference implementation lives in
`brocode/cipher.py` and matches this spec exactly.

## The idea

Two or more people share secret keys. To hide a message:

1. Each letter is shifted by a value taken from the key (used cyclically).
2. The shifted letter is then mapped through a **keyed alphabet** built from
   the key.

Only the letters `A-Z` are encrypted. Spaces, punctuation, and digits are
copied through unchanged, so the message keeps its shape and decrypts back to
the exact original text. The **case** (upper/lower) of each letter is
preserved, so text round-trips exactly.

For a group, use a **key dictionary**: a local file mapping each guy's label
to his own key. An encrypted message carries the recipient's label in an
envelope (not the key itself); the actual key stays in the dictionary, which
the outsiders never see. See the *Key dictionary & envelopes* section below.

## Definitions

- **Alphabet**: `A B C D E F G H I J K L M N O P Q R S T U V W X Y Z`
  (indexed `A=0, B=1, … Z=25`).
- **Key**: one or more letters `A-Z`, case-insensitive. Used cyclically.
- **Keyed alphabet (S)**: a 26-letter permutation built from the key:
  1. Write the key's letters in order, dropping duplicates.
  2. Append the rest of the alphabet (`A-Z`) in order, skipping letters
     already used.

## Keyed alphabet example

Key = `BRO`:

1. Key letters without duplicates: `B R O`
2. Remaining alphabet letters: `A C D E F G H I J K L M N P Q S T U V W X Y Z`
3. So `S = B R O A C D E F G H I J K L M N P Q S T U V W X Y Z`

Indexing `S` from 0:
`0=B 1=R 2=O 3=A 4=C 5=D 6=E 7=F 8=G 9=H 10=I 11=J 12=K 13=L 14=M
15=N 16=P 17=Q 18=S 19=T 20=U 21=V 22=W 23=X 24=Y 25=Z`

## Encryption

For each character at position `i` (**counting every character**, including
non-letters) in the message:

- If the character is **not** a letter `A-Z`: copy it unchanged.
- If it **is** a letter:
  1. `p` = its alphabet index (`A=0 … Z=25`).
  2. `k` = alphabet index of the key letter at position `i mod len(key)`.
  3. `v = (p + k) mod 26`.
  4. output `S[v]` (the `v`-th letter of the keyed alphabet), with the **same
     case** as the original letter (upper stays upper, lower stays lower).

## Decryption (the inverse)

For each character at position `i`:

- If it is **not** a letter `A-Z`: copy it unchanged.
- If it **is** a letter:
  1. `v` = index of the ciphertext letter within the keyed alphabet `S`.
  2. `k` = alphabet index of the key letter at position `i mod len(key)`.
  3. `p = (v - k) mod 26`.
  4. output the alphabet letter at index `p`, with the **same case** as the
     ciphertext letter (so the original plaintext case is restored).

## Worked example

Key = `BRO`, so `S = BROACDEFGHIJKLMNPQSTUVWXYZ`.
Key-letter values cycle: `B=1, R=17, O=14, B=1, R=17, …`

Encrypt `HELLO`:

| i | char | p | key char | k | v=(p+k)%26 | S[v] |
|---|------|---|----------|---|-------------|------|
| 0 | H | 7 | B | 1 | 8  | G |
| 1 | E | 4 | R | 17 | 21 | V |
| 2 | L | 11 | O | 14 | 25 | Z |
| 3 | L | 11 | B | 1 | 12 | K |
| 4 | O | 14 | R | 17 | 5  | D |

`HELLO` → `GVZKD`.

Decrypt `GVZKD` with the same key: each cipher letter's index in `S`,
subtract `k`, mod 26, maps back to `HELLO`.

## Properties

- **Deterministic**: same message + same key always produce the same output.
  No randomness, no salt, no IV. This is required so an AI can reproduce
  results by hand.
- **Reversible**: `decrypt(encrypt(m, k), k) == m`, exactly (including case).
- **Position-sensitive**: the key index uses the full-string position, so
  spaces and punctuation must be preserved for the other side to decrypt
  correctly. Do not strip them.

## Key dictionary & envelopes (group mode)

For a group of guys where each guy has his own key, use a **key dictionary**:
a JSON object mapping a **label** to a **key**.

```json
{ "bro": "BRO", "guy2": "SECRETKEY", "guy3": "MAPLE" }
```

This dictionary is a local file on the guys' machines. **It is never shared
with the outsiders.**

**Envelope format.** An encrypted message is wrapped in an envelope that
carries the recipient's label (a *reference* to the key), **not the key
itself**:

```
BC1|<label>|<ciphertext>
```

Example: `BC1|guy2|GVZKD...`

- The first segment `BC1` is a version marker.
- The second segment is the key **label** to look up in the dictionary.
- The third segment is the raw ciphertext produced by the cipher above.

The fields are separated by `|`. Because an envelope is parsed by splitting
on the first two `|` and rejoining the rest, the ciphertext may safely
contain `|` characters.

**Encrypt for a label:**

1. Look up `label` in the dictionary to get the real key `k`.
2. Encrypt the message with `k` using the cipher above -> ciphertext `C`.
3. Output the envelope `BC1|label|C`.

**Decrypt an envelope:**

1. Split the envelope to recover the `label` and `C`.
2. Look up `label` in the dictionary to get `k`.
3. Decrypt `C` with `k` using the cipher above -> plaintext.

**Why this is secure against the outsiders (and their AI):** the outsiders may
see the envelope (including the label), but the label is just a name — the
actual secret key lives only in the dictionary they don't have. With no key,
neither the outsiders nor an AI they prompt can decrypt the ciphertext.

**Raw mode.** If you don't want envelopes, you can skip the dictionary and
encrypt/decrypt directly with one shared key (`key` parameter). The output
is the raw ciphertext with no envelope. This is the simplest mode and the one
an AI can reproduce most easily from this spec.

## AI recipe (how a chatbot decrypts a message)

Give the AI the dictionary and an encrypted envelope, and it can decrypt with
no code. Exactly:

1. **Read the envelope.** If the message starts with `BC1|`, it's an envelope.
   Split on `|`:
   - segment 0 = `BC1` (version marker, ignore)
   - segment 1 = the **label**
   - segments 2..end = the **ciphertext** (rejoin with `|` if it had any)
2. **Look up the key.** Find `label` in the dictionary. The value is the key
   `k`. If the label isn't in the dictionary, say so — you can't decrypt
   without the key.
3. **Decrypt the ciphertext** with key `k` using the *Decryption* steps above:
   for each letter, find its index in the keyed alphabet `S`, subtract the
   cyclic key letter's value, mod 26, map back to the alphabet. Pass
   non-letters through unchanged and keep each letter's case.
4. **Return the plaintext.**

For raw mode (no envelope), skip step 1 and use the given key directly.

To **encrypt** for a label: look up the key, encrypt with the *Encryption*
steps above, then wrap the result as `BC1|label|ciphertext`.

This is the whole reason the spec is written this way: a chatbot given the
dictionary can follow these four steps and produce the exact same output as
the tool.

## Verification

Run:

```
python -m unittest discover -s tests -v
```

The tests include the worked example above as a regression test, so any change
to the cipher that breaks the spec will fail.
