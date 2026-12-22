"""Blackwing Protocol: reimplementation of the validator (bw.py) + candidate checker.
The validator only checks a 32-bit fold (0xbdcd40b2) of a 36-byte input, so accepted
inputs are not unique. Collisions are found with brute.c (tail brute force) and dfs2.c
(word-phrase DFS); this script checks candidate files.
usage: python solve.py cand1.txt [cand2.txt ...]   (one inner or full flag per line)
"""
import sys
from bw import run

TARGET = 0xbdcd40b2

def ok(flag: str) -> bool:
    b = flag.encode()
    if len(b) != 36:
        return False
    a, g = run(b)
    return a == TARGET and g != 0

if __name__ == '__main__':
    for path in sys.argv[1:]:
        for line in open(path, encoding='utf-8'):
            s = line.strip()
            if not s:
                continue
            f = s if s.startswith('TAS{') else 'TAS{' + s + '}'
            if ok(f):
                print('ACCEPTED', f)
