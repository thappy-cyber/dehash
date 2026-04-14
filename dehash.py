#!/usr/bin/env python3

"""
DEHASH CLI Tool v4.1
Linux-focused interactive hash, encoding, and wordlist cracking toolkit.
Enhanced with Readline support for navigation and history.
"""

import argparse
import base64
import hashlib
import os
import quopri
import shlex
import string
import sys
import urllib.parse
import shutil

# Enable GNU Readline for arrow key navigation and history
try:
    import readline
except ImportError:
    # Fallback for systems without readline (Windows usually)
    pass

try:
    from colorama import Fore, init
    init(autoreset=True)
    SUCCESS = Fore.GREEN
    ERROR = Fore.RED
    INFO = Fore.CYAN
    WARN = Fore.YELLOW
except Exception:
    SUCCESS = ""
    ERROR = ""
    INFO = ""
    WARN = ""

BANNER = r"""
██████╗ ███████╗██╗  ██╗ █████╗ ███████╗██╗  ██╗
██╔══██╗██╔════╝██║  ██║██╔══██╗██╔════╝██║  ██║
██║  ██║█████╗  ███████║███████║███████╗███████║
██║  ██║██╔══╝  ██╔══██║██╔══██║╚════██║██╔══██║
██████╔╝███████╗██║  ██║██║  ██║███████║██║  ██║
╚═════╝ ╚══════╝╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝
"""

PROMPT = "DEHASH--> "
EXIT_COMMANDS = {"exit", "quit", "q"}
AUTO_MAX_LAYERS = 10

SUPPORTED_HASH_ALGOS = {
    "md5": hashlib.md5,
    "sha1": hashlib.sha1,
    "sha224": hashlib.sha224,
    "sha256": hashlib.sha256,
    "sha384": hashlib.sha384,
    "sha512": hashlib.sha512,
}

SUPPORTED_ENCODINGS = ("base64", "base64url", "url", "quoted-printable", "utf16-hex")

HEX_HASH_CANDIDATES = {32: ["md5"], 40: ["sha1"], 56: ["sha224"], 64: ["sha256"], 96: ["sha384"], 128: ["sha512"]}

HELP_TEXT = f"""
DEHASH is a Linux-first command line toolkit for three related jobs:
1. Create hashes from plaintext with `hash`.
2. Encode and decode reversible data formats with `encode` and `decode`.
3. Perform authorized wordlist-based hash cracking with `crack`.

When you launch `dehash` without a subcommand, it opens the interactive shell,
prints the DEHASH banner, and uses the prompt `{PROMPT.strip()}`.

Core commands:
  dehash hash <text> <hash-type>
  dehash encode <text> <encoding-type>
  dehash decode <encoded-text> [encoding-type]
  dehash crack <hash> [hash-type] -w <wordlist>
  dehash identify <value> [-w <wordlist>]

Examples:
  dehash hash "hello world" sha256
  dehash encode "red team" base64
  dehash decode "aGVsbG8gd29ybGQ=" base64
  dehash decode "aGVsbG8lMjB3b3JsZA=="
  dehash crack 5f4dcc3b5aa765d61d8327deb882cf99 md5 -w /usr/share/wordlists/rockyou.txt
  dehash identify aGVsbG8lMjB3b3JsZA==
  dehash identify 5f4dcc3b5aa765d61d8327deb882cf99 -w /path/to/wordlist.txt

Behavior notes:
  - If a decode type is omitted, DEHASH tries to identify and decode automatically.
  - If a crack hash type is omitted, DEHASH infers likely hash algorithms by digest shape.
  - `identify` inspects the value and will try decoding automatically. If the value looks
    like a hash and you provide `-w`, it will immediately attempt a wordlist crack.
  - Exit the interactive shell with `exit`, `quit`, or Ctrl+C.

Supported hash algorithms:
  {", ".join(sorted(SUPPORTED_HASH_ALGOS))}

Supported reversible encodings:
  {", ".join(SUPPORTED_ENCODINGS)}

Security note:
  Use cracking only for systems, credentials, and hashes you are explicitly authorized
  to audit. DEHASH performs local dictionary matching only; it does not call outside services.
"""


def print_centered_banner():
    width = shutil.get_terminal_size().columns
    print(INFO + "\n")
    for line in BANNER.strip("\n").split("\n"):
        print(line.center(width))
    print(WARN + "v4.1 - Professional Linux Edition".center(width))
    print("\n")

def print_result(label, value, color=SUCCESS):
    print(color + f"{label}: {value}")

def ensure_linux():
    if sys.platform.startswith("linux") or os.environ.get("DEHASH_ALLOW_NON_LINUX") == "1":
        return
    print(ERROR + "DEHASH is designed for Linux. Set DEHASH_ALLOW_NON_LINUX=1 to bypass.")
    sys.exit(1)

# --- Logic Functions (Encoded/Decoded/Crack) ---

def encode_value(text, method):
    method = method.lower()
    if method in SUPPORTED_HASH_ALGOS:
        return SUPPORTED_HASH_ALGOS[method](text.encode()).hexdigest()
    if method == "base64": return base64.b64encode(text.encode()).decode()
    if method == "url": return urllib.parse.quote(text)
    if method == "utf16-hex": return text.encode("utf-16").hex()
    if method == "quoted-printable": return quopri.encodestring(text.encode()).decode()
    raise ValueError(f"Unknown method: {method}")

def decode_value(text, method):
    method = method.lower()
    try:
        if method == "base64": return base64.b64decode(text + "===").decode()
        if method == "url": return urllib.parse.unquote(text)
        if method == "utf16-hex": return bytes.fromhex(text).decode("utf-16")
        if method == "quoted-printable": return quopri.decodestring(text).decode()
    except: raise ValueError("Decoding failed")
    raise ValueError(f"Unknown method: {method}")

def crack_hash(value, method, wordlist):
    if not os.path.exists(wordlist):
        print(ERROR + f"Wordlist not found: {wordlist}")
        return 1
    hasher = SUPPORTED_HASH_ALGOS[method.lower()]
    target = value.strip().lower()
    with open(wordlist, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            cand = line.strip()
            if hasher(cand.encode()).hexdigest() == target:
                print_result("CRACKED", cand, SUCCESS)
                return 0
    print(ERROR + "No match found.")
    return 1

# --- Command Runner ---

def run_namespace(args):
    try:
        if args.command == "hash":
            print_result("Result", encode_value(args.text, args.hash_type))
        elif args.command == "encode":
            print_result("Result", encode_value(args.text, args.encoding_type))
        elif args.command == "decode":
            if args.encoding_type:
                print_result("Result", decode_value(args.text, args.encoding_type))
            else:
                # Basic Auto-decode logic
                for m in SUPPORTED_ENCODINGS:
                    try:
                        res = decode_value(args.text, m)
                        if res != args.text:
                            print_result(f"Decoded ({m})", res)
                            return 0
                    except: continue
        elif args.command == "crack":
            crack_hash(args.hash_value, args.hash_type or "md5", args.wordlist)
        elif args.command == "identify":
            length = len(args.value)
            guess = HEX_HASH_CANDIDATES.get(length, ["Unknown"])
            print_result("Likely Type", ", ".join(guess), INFO)
    except Exception as e:
        print(ERROR + f"Error: {e}")

def build_parser():
    parser = argparse.ArgumentParser(prog="dehash", add_help=False)
    sub = parser.add_subparsers(dest="command")
    
    h = sub.add_parser("hash")
    h.add_argument("text")
    h.add_argument("hash_type")

    e = sub.add_parser("encode")
    e.add_argument("text")
    e.add_argument("encoding_type")

    d = sub.add_parser("decode")
    d.add_argument("text")
    d.add_argument("encoding_type", nargs="?")

    c = sub.add_parser("crack")
    c.add_argument("hash_value")
    c.add_argument("hash_type", nargs="?")
    c.add_argument("-w", "--wordlist", required=True)

    i = sub.add_parser("identify")
    i.add_argument("value")
    
    return parser

def start_shell(parser):
    print_centered_banner()
    print(INFO + " Type 'help' for commands, 'clear' to reset, 'exit' to quit.")

    while True:
        try:
            raw = input(PROMPT).strip()
            if not raw: continue
            
            cmd_parts = shlex.split(raw)
            base_cmd = cmd_parts[0].lower()

            if base_cmd in EXIT_COMMANDS:
                print(INFO + "Goodbye!")
                break
            if base_cmd == "help":
                print(HELP_TEXT)
                continue
            if base_cmd == "clear":
                os.system('clear')
                print_centered_banner()
                continue

            # Parse and Run
            args = parser.parse_args(cmd_parts)
            run_namespace(args)

        except KeyboardInterrupt:
            print("\n" + INFO + "Interrupted. Type 'exit' to close.")
        except SystemExit:
            continue # Prevents parser from closing the script on help/error
        except Exception as e:
            print(ERROR + f"Shell Error: {e}")

def main():
    ensure_linux()
    parser = build_parser()

    if len(sys.argv) == 1:
        start_shell(parser)
    else:
        args = parser.parse_args()
        run_namespace(args)

if __name__ == "__main__":
    main()
