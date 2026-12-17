#!/usr/bin/env python3
"""
gen_vm_vectors.py — build a differential corpus from the PYTHON reference VM.

For each program:
  1. JSON-encode it
  2. XOR with a key (the "requirements token")
  3. base64 -> `dx`, the exact shape sentinel/req hands the client
  4. run the REFERENCE VM on dx and record what it resolves to

The Node port is replayed against the same blobs. Because the expectations come
from the reference implementation rather than from my own reading, agreement is
real evidence.

TWO SEMANTICS THAT ARE EASY TO GET WRONG, AND BIT ME:

  * Opcode 3 takes its argument RAW. `[3, 40]` resolves the NUMBER 40, not the
    contents of register 40. A program that wants to resolve a computed value
    must dereference it: `[7, <reg holding resolve>, <src reg>]`. An earlier
    version of this file used `[3, N]` everywhere and every vector trivially
    resolved to a literal.

  * The register map IS the dispatch table. Writing data into register N
    destroys opcode N, so data here lives in the 40s/50s, clear of every opcode
    in play.

  python3 tools/gen_vm_vectors.py [count] > vm_vectors.json
"""
import base64
import json
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "upstream"))
from turnstile_vm import process_turnstile_new  # noqa: E402

UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36")

STRINGS = ["hello", "a b c", "", 'quote"inside', "back\\slash", "caf\u00e9",
           "\u4e2d\u6587", "tab\there", "line\nbreak", "=", "{not json}"]
NUMBERS = [0, 1, 2, 7, 42, -3, 3.5, 0.25, -1.75, 1000000]
CONTAINERS = [[1, 2, 3], ["a", "b"], [], {"k": "v"}, {"n": 1, "s": "x"},
              {"nested": {"a": [1, 2]}}, {"u": "caf\u00e9"}]
KEYS = ["a", "k", "n", "s", "nested", "missing", "u"]

# Dereferencing a register without going through the map. Opcode 7 calls
# `regs[n]` with `regs[arg]`-evaluated arguments, and register 3 *is* the resolve
# handler, so `[7, 3, src]` resolves the CONTENTS of src.
#
# Do NOT do this via op 6 on the register map. In the Python reference `regs` is
# keyed by int, so `obj.get(_to_str(key))` always misses and returns undefined;
# in real JS the keys are strings and it hits. That is a latent bug in the
# reference, not in the port, and it is listed as a known divergence in
# CHATGPT_PROTOCOL.md. Keeping it out of the corpus keeps this test measuring
# what both implementations actually agree on.
RESOLVE_SETUP = []


def deref(src):
    return [7, 3, src]


def templates(r):
    s1, s2 = r.choice(STRINGS), r.choice(STRINGS)
    n1, n2 = r.choice(NUMBERS), r.choice(NUMBERS)
    c1 = r.choice(CONTAINERS)
    k = r.choice(KEYS)
    js = json.dumps(c1)
    out = []

    def t(prog, src):
        out.append((prog, src))

    t([[2, 40, s1], [2, 41, s2], [5, 40, 41]], 40)                      # 5 js `+` / push
    t([[2, 40, n1], [2, 41, n2], [33, 42, 40, 41]], 42)                 # 33 multiply
    t([[2, 40, s1], [2, 41, s2], [1, 40, 41], [1, 40, 41]], 40)         # 1 xor twice = identity
    t([[2, 40, s1], [19, 40], [18, 40]], 40)                            # 19/18 b64 round trip
    t([[2, 40, c1]], 40)                                                # toStr(container)
    t([[2, 40, js], [14, 41, 40], [2, 42, k], [6, 43, 41, 42]], 43)     # 14 + 6 index
    t([[2, 40, n1], [2, 41, n2], [35, 42, 40, 41]], 42)                 # 35 divide
    t([[2, 40, n1], [2, 41, n2], [29, 42, 40, 41]], 42)                 # 29 less-than
    t([[2, 40, s1], [8, 41, 40]], 41)                                   # 8 copy
    t([[2, 40, [1, 2, 3]], [2, 41, n1], [5, 40, 41]], 40)               # 5 array push
    t([[2, 40, [1, 2, 3]], [2, 41, 2], [27, 40, 41]], 40)               # 27 array remove
    t([[2, 40, 10], [2, 41, 3], [8, 42, 40], [27, 42, 41]], 42)          # 27 numeric subtract
    t([[2, 40, c1], [15, 41, 40]], 41)                                  # 15 json stringify
    t([[2, 40, s1], [34, 41, 40]], 41)                                  # 34 await
    t([[2, 40, "obj"], [2, 41, "field"], [24, 42, 40, 41]], 42)         # 24 bind, string fallback
    t([[2, 40, c1], [2, 41, k], [24, 42, 40, 41]], 42)                  # 24 bind, object path
    t([[2, 40, s1], [22, 41, [[2, 40, s2]]]], 40)                       # 22 subprogram writes reg40
    # 20 conditional call: when the two registers are equal, call register 2
    # (the op2 handler, referenced directly by its register number) to plant a
    # value. Same trick for 21 and 23.
    t([[2, 40, 5], [2, 41, 5], [20, 40, 41, 2, 45, s1]], 45)
    t([[2, 40, 1], [2, 41, 9], [2, 42, 2], [21, 40, 41, 42, 2, 45, s1]], 45)
    t([[2, 40, 1], [23, 40, 2, 45, s1]], 45)
    # 30 closure: define, then call it, body copies reg40 into reg43
    t([[2, 40, s1], [30, 41, 40, 42, [], [8, 43, 40]], [7, 41]], 43)
    # 0 re-enter: nested program supplied inline, resolved by the outer run
    return out


def build_inner(r):
    """A nested dx blob for the op-0 continuation case."""
    s = r.choice(STRINGS)
    prog = [[2, 40, s]] + [deref(40)]
    key = "".join(r.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(12))
    raw = json.dumps(prog)
    xored = "".join(chr(ord(c) ^ ord(key[i % len(key)])) for i, c in enumerate(raw))
    return base64.b64encode(xored.encode("utf-8", "surrogateescape")).decode()


def main():
    count = int(sys.argv[1]) if len(sys.argv) > 1 else 120
    r = random.Random(20261210)
    vectors = []
    seen = set()
    attempts = 0
    while len(vectors) < count and attempts < count * 30:
        attempts += 1
        prog, src = r.choice(templates(r))
        script_srcs = []
        # Occasionally add the op-11 script probe with real srcs to match against.
        if r.random() < 0.2:
            inner = build_inner(r)
            prog = [p for p in prog] + [[2, 47, inner], [0, 47]]
            src = None  # resolved by the nested program
            script_srcs = []
        elif r.random() < 0.2:
            script_srcs = ["https://chatgpt.com/sentinel/20260810913b/sdk.js",
                           "https://chatgpt.com/backend-api/sentinel/frame.html"]
            prog = prog + [[2, 48, r"sentinel/[^/]+/sdk\.js"], [11, 49, 48]]
            src = 49
        if src is not None:
            prog = prog + RESOLVE_SETUP + [deref(src)]

        key = "".join(r.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(16))
        raw = json.dumps(prog)
        xored = "".join(chr(ord(c) ^ ord(key[i % len(key)])) for i, c in enumerate(raw))
        dx = base64.b64encode(xored.encode("utf-8", "surrogateescape")).decode()
        try:
            expected = process_turnstile_new(dx, key, UA, script_srcs)
        except Exception as e:  # noqa: BLE001
            expected = f"__error__:{type(e).__name__}"
        sig = (json.dumps(prog, sort_keys=True), key)
        if sig in seen:
            continue
        seen.add(sig)
        vectors.append({"dx": dx, "key": key, "ua": UA, "scriptSrcs": script_srcs,
                        "program": prog, "expected": expected})
    json.dump({"ua": UA, "count": len(vectors), "vectors": vectors}, sys.stdout)


if __name__ == "__main__":
    main()
