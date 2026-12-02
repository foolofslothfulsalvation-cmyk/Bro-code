"""Command-line interface for Bro-code.

Supports two modes:

* Raw mode — one shared key, raw ciphertext. Good for quick use and for
  letting an AI reproduce the cipher by hand.
* Dictionary mode — a local key dictionary maps labels to per-guy keys; you
  encrypt to a recipient's label and the message carries that label in an
  envelope. The girls don't have the dictionary, so they can't decrypt.

Manage the dictionary with the ``dict`` subcommand:

    python -m brocode dict add keys.json bro1 BRO      # Josh says "I'm bro1"
    python -m brocode dict list keys.json
    python -m brocode dict remove keys.json bro1

Examples:

    # Raw mode
    python -m brocode encrypt --key BRO --message "Meet at 9"
    python -m brocode decrypt --key BRO --message "GVZKD"

    # Dictionary mode
    python -m brocode encrypt -d keys.json --to bro1 --message "Meet at 9"
    python -m brocode decrypt -d keys.json --message "BC1|bro1|GVZKD..."

    # Read message from a file / stdin
    python -m brocode encrypt --key BRO -f secret.txt
    python -m brocode encrypt --key BRO < secret.txt
"""

import argparse
import json
import os
import sys

from .message import process, load_dictionary, is_envelope


def _read_message(args, parser):
    """Resolve the message from --message, --file, or stdin."""
    if args.message is not None:
        return args.message
    if args.file is not None:
        with open(args.file, "r", encoding="utf-8") as handle:
            return handle.read()
    if not sys.stdin.isatty():
        return sys.stdin.read()
    parser.error("provide a message with --message, --file, or pipe it via stdin")


def _load_dict_file(path):
    """Load a JSON dictionary from ``path`` (or '-' for stdin).

    If the file does not yet exist, start with an empty dictionary so the
    ``dict add`` command can create it from scratch.
    """
    if path == "-":
        return load_dictionary(sys.stdin.read())
    if not os.path.exists(path):
        return {}
    with open(path, "r", encoding="utf-8") as handle:
        return load_dictionary(handle.read())


def _save_dict_file(path, dictionary):
    """Write a dictionary back to ``path`` as pretty JSON."""
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(dictionary, handle, indent=2, sort_keys=True)
        handle.write("\n")


def _cmd_dict_add(args):
    """Add or update a label -> key entry in the dictionary file."""
    dictionary = _load_dict_file(args.dict_file)
    dictionary[args.label] = args.key
    _save_dict_file(args.dict_file, dictionary)
    print("Added label '%s' with key '%s' to %s." % (args.label, args.key, args.dict_file))


def _cmd_dict_list(args):
    """List all labels and keys in the dictionary."""
    dictionary = _load_dict_file(args.dict_file)
    if not dictionary:
        print("Dictionary is empty: %s" % args.dict_file)
        return
    print("Labels in %s:" % args.dict_file)
    for label in sorted(dictionary):
        print("  %-12s -> %s" % (label, dictionary[label]))


def _cmd_dict_remove(args):
    """Remove a label from the dictionary."""
    dictionary = _load_dict_file(args.dict_file)
    if args.label not in dictionary:
        print("No label '%s' in %s." % (args.label, args.dict_file))
        return
    del dictionary[args.label]
    _save_dict_file(args.dict_file, dictionary)
    print("Removed label '%s' from %s." % (args.label, args.dict_file))


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="brocode",
        description="Bro-code cipher — encrypt/decrypt messages so others can't read them.",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    # --- encrypt / decrypt ---
    for action in ("encrypt", "decrypt"):
        sp = sub.add_parser(action, help="%s a message" % action)
        sp.add_argument("--key", "-k", help="secret keyword for raw mode (letters only)")
        sp.add_argument("--to", help="recipient label in dictionary mode (encryption only)")
        sp.add_argument(
            "-d", "--dict", dest="dict_file",
            help="path to a JSON key dictionary (label -> key)",
        )
        sp.add_argument("--message", "-m", help="message text to process")
        sp.add_argument("--file", "-f", help="read the message from a file")
        sp.set_defaults(func=action)

    # --- dict management ---
    dict_p = sub.add_parser("dict", help="manage the key dictionary (add/list/remove)")
    dict_sub = dict_p.add_subparsers(dest="dict_cmd", required=True)

    p_add = dict_sub.add_parser("add", help="add a label with a key (e.g. 'bro1 BRO')")
    p_add.add_argument("dict_file", help="path to the dictionary JSON file")
    p_add.add_argument("label", help="the label, e.g. bro1")
    p_add.add_argument("key", help="the key, e.g. BRO")
    p_add.set_defaults(func=_cmd_dict_add)

    p_list = dict_sub.add_parser("list", help="list all labels and keys")
    p_list.add_argument("dict_file", help="path to the dictionary JSON file")
    p_list.set_defaults(func=_cmd_dict_list)

    p_remove = dict_sub.add_parser("remove", help="remove a label")
    p_remove.add_argument("dict_file", help="path to the dictionary JSON file")
    p_remove.add_argument("label", help="the label to remove")
    p_remove.set_defaults(func=_cmd_dict_remove)

    args = parser.parse_args(argv)

    # Dictionary management commands handle their own logic.
    if args.func in (_cmd_dict_add, _cmd_dict_list, _cmd_dict_remove):
        args.func(args)
        return

    # --- encrypt / decrypt ---
    message = _read_message(args, parser)

    dictionary = None
    if args.dict_file:
        dictionary = _load_dict_file(args.dict_file)

    try:
        result = process(
            args.func,
            message,
            key=args.key,
            to_label=args.to,
            dictionary=dictionary,
        )
    except ValueError as exc:
        parser.error(str(exc))

    print(result)


if __name__ == "__main__":
    main()
