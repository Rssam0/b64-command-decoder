#!/usr/bin/env python3
# b64_decoder.py
# scans a text file (like a shell history or a log) for base64 blobs,
# decodes them, and flags the ones hiding sketchy commands.
# learning project. only tested on made-up sample files.

import base64
import re
import sys

# base64 blobs: at least 12 chars, proper padding
BLOB = re.compile(r"[A-Za-z0-9+/]{12,}={0,2}")

# decoded content that should make you suspicious
RED_FLAGS = [
    ("| bash", "downloads and runs a script sight unseen"),
    ("|bash", "downloads and runs a script sight unseen"),
    ("| sh", "pipes something into a shell"),
    ("/dev/tcp", "bash reverse shell pattern"),
    ("rm -rf", "deletes things, aggressively"),
    ("chmod +x", "makes a dropped file executable"),
    ("curl ", "downloads something"),
    ("wget ", "downloads something"),
    ("nc -e", "netcat with a command attached, classic shell"),
]

def try_decode(blob):
    # returns decoded text, or None if it's not really base64 text
    if len(blob) % 4 != 0:
        return None
    try:
        raw = base64.b64decode(blob, validate=True)
        text = raw.decode("utf-8")
    except Exception:
        return None
    if not all(c.isprintable() or c in "\n\t" for c in text):
        return None
    return text

def main(path):
    flagged = 0
    decoded_ok = 0
    with open(path) as f:
        lines = f.readlines()

    for n, line in enumerate(lines, 1):
        for m in BLOB.finditer(line):
            blob = m.group(0)
            text = try_decode(blob)
            if text is None:
                continue  # not decodable text, probably a hash or random string
            decoded_ok += 1
            reasons = [why for pat, why in RED_FLAGS if pat in text.lower()]
            print(f"line {n}: {blob[:40]}{'...' if len(blob) > 40 else ''}")
            print(f"  decodes to: {text}")
            if reasons:
                flagged += 1
                print(f"  FLAGGED: {reasons[0]}")
            else:
                print("  looks harmless")
            print()

    print(f"done: {decoded_ok} decodable blob(s), {flagged} flagged")

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: python3 b64_decoder.py <file to scan>")
        sys.exit(1)
    main(sys.argv[1])
