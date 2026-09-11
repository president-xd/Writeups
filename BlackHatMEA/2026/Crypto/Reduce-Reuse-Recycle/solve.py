#!/usr/bin/env python3
"""Local, black-box solver for prob.py. Run: python solve.py"""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import time

from Crypto.Cipher import AES

ROOT = Path(__file__).resolve().parent
ONE = 1 << 127
R = 0xE1000000000000000000000000000000
CHARS = ('@', 'A', '\u0080', '\u0480', '\u0800', '\U00010000')
QUERY = ''.join(CHARS)
SUFFIX = b'|encrypted by '


def mul(x: int, y: int) -> int:
    """GF(2^128) multiplication in NIST's reflected GHASH convention."""
    z = 0
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= y
        y = (y >> 1) ^ (R if y & 1 else 0)
    return z


def power(x: int, n: int) -> int:
    z = ONE
    while n:
        if n & 1:
            z = mul(z, x)
        x = mul(x, x)
        n >>= 1
    return z


def inv(x: int) -> int:
    if not x:
        raise ValueError('Degenerate GHASH key; restart with fresh random keys.')
    return power(x, (1 << 128) - 2)


def gh(h: int, data: bytes) -> int:
    """GHASH with empty AAD, including the ciphertext bit-length block."""
    x = 0
    for i in range(0, len(data), 16):
        block = int.from_bytes(data[i:i + 16].ljust(16, b'\0'), 'big')
        x = mul(x ^ block, h)
    return mul(x ^ (len(data) * 8), h)


def project(x: int) -> int:
    return int(x.to_bytes(16, 'big').hex()[::2], 16)


def equations(columns: list[int], rhs: int, bits: int):
    return [(sum(((c >> i) & 1) << j for j, c in enumerate(columns)),
             (rhs >> i) & 1) for i in range(bits)]


def reduce_rows(rows):
    pivots = {}
    for mask, bit in rows:
        while mask:
            p = mask.bit_length() - 1
            if p in pivots:
                m, b = pivots[p]
                mask ^= m
                bit ^= b
            else:
                pivots[p] = mask, bit
                break
        else:
            if bit:
                raise ValueError('Inconsistent tags or equations.')
    for p in sorted(pivots):
        mask, bit = pivots[p]
        for q in sorted(pivots):
            if q < p and (mask >> q) & 1:
                m, b = pivots[q]
                mask ^= m
                bit ^= b
        pivots[p] = mask, bit
    return pivots


def recover_h(tags: list[str]) -> int:
    t = [int(x, 16) for x in tags]
    rows = []
    for a, b in ((0, 1), (2, 3)):
        delta = (int.from_bytes(CHARS[a].encode().ljust(16, b'\0'), 'big') ^
                 int.from_bytes(CHARS[b].encode().ljust(16, b'\0'), 'big'))
        columns = [project(mul(delta, 1 << i)) for i in range(128)]
        rows.extend(equations(columns, t[a] ^ t[b], 64))
    pivots = reduce_rows(rows)
    if len(pivots) != 128:
        raise ValueError('Authentication-key system is not full rank.')
    h4 = sum(bit << p for p, (_, bit) in pivots.items())
    return power(h4, 1 << 126)


def key_space(h: int, tags: list[str]):
    """Return 160 affine ASCII-bit forms in 48 free Boolean variables."""
    def diff(key_ascii, stream):
        hashes = []
        for i in (0, 2, 4, 5):
            p = CHARS[i].encode() + SUFFIX + key_ascii
            hashes.append(gh(h, bytes(c ^ stream[j] for j, c in enumerate(p))))
        return (project(hashes[0] ^ hashes[1]) << 64) | project(hashes[2] ^ hashes[3])

    base, zero = b'0' * 32, bytes(50)
    constant = diff(base, zero)
    columns = []
    # ASCII hex is 0x30 XOR low_nibble XOR (0x50 if letter else 0).
    for i in range(32):
        for mask in (1, 2, 4, 8, 0x50):
            key_ascii = bytearray(base)
            key_ascii[i] ^= mask
            columns.append(diff(key_ascii, zero) ^ constant)
    # Only these two uncancelled keystream bytes enter the length differences.
    for j in (47, 49):
        for bit in range(8):
            stream = bytearray(50)
            stream[j] = 1 << bit
            columns.append(diff(base, stream) ^ constant)
    t = [int(x, 16) for x in tags]
    rhs = (((t[0] ^ t[2]) << 64) | (t[4] ^ t[5])) ^ constant
    pivots = reduce_rows(equations(columns, rhs, 128))
    free = [i for i in range(176) if i not in pivots]
    if len(free) != 48:
        raise ValueError(f'Unexpected key-system dimension {len(free)}; restart.')
    result = []
    for i in range(160):
        if i in pivots:
            mask, bit = pivots[i]
            mask ^= 1 << i
        else:
            mask, bit = 1 << i, 0
        result.append((sum(((mask >> p) & 1) << j for j, p in enumerate(free)), bit))
    return result


def recover_nonce(key: bytes, h: int, high: list[str], low: list[str]) -> bytes:
    tags = [int(''.join(a + b for a, b in zip(hi, lo)), 16)
            for hi, lo in zip(high, low)]
    plain = [ch.encode() + SUFFIX + key.hex().encode() for ch in CHARS]
    u = [tag ^ gh(h, p) for tag, p in zip(tags, plain)]
    h2 = mul(h, h)
    inverse_h2 = inv(h2)
    # Lengths 49 and 50 differ by the second byte of counter block 4.
    last = mul(u[4] ^ u[5], inverse_h2)
    if last & ~(255 << 112):
        raise ValueError('Invalid reconstructed tags.')
    byte49 = last >> 112
    denom = inv(ONE ^ h)
    value = u[4] ^ mul(h, u[2])
    aes = AES.new(key, AES.MODE_ECB)
    for byte48 in range(256):
        s = mul(value ^ mul(byte48 << 120, h2), denom)
        j0 = int.from_bytes(aes.decrypt(s.to_bytes(16, 'big')), 'big')
        counter4 = (j0 & ~0xFFFFFFFF) | ((j0 + 4) & 0xFFFFFFFF)
        block4 = aes.encrypt(counter4.to_bytes(16, 'big'))
        if block4[:2] != bytes((byte48, byte49)):
            continue
        nonce = mul(j0 ^ mul(128, h), inverse_h2).to_bytes(16, 'big')
        if all(int.from_bytes(AES.new(key, AES.MODE_GCM, nonce=nonce)
                              .encrypt_and_digest(p)[1], 'big') == tag
               for p, tag in zip(plain, tags)):
            return nonce
    raise ValueError('No nonce matches all six complete tags.')


class Backend:
    def __init__(self, distro: str, workers: int):
        self.workers = workers
        self.prefix = ['wsl', '-d', distro, '--'] if os.name == 'nt' else []
        self.source = ROOT / 'search.cpp'
        self.binary = ROOT / 'search'

    def path(self, path: Path) -> str:
        if not self.prefix:
            return str(path)
        return subprocess.check_output(self.prefix + ['wslpath', '-a', path.as_posix()], text=True).strip()

    def prepare(self):
        if not self.binary.exists() or self.binary.stat().st_mtime < self.source.stat().st_mtime:
            print('[*] Building the key-search helper...', flush=True)
            subprocess.run(self.prefix + ['g++', '-O3', '-march=native',
                           '-Wno-deprecated-declarations', self.path(self.source),
                           '-pthread', '-lcrypto', '-o', self.path(self.binary)], check=True)

    def recover(self, h: int, forms) -> bytes:
        with tempfile.NamedTemporaryFile(mode='w', prefix='.solve-', suffix='.txt',
                                         dir=ROOT, delete=False) as f:
            path = Path(f.name)
            f.write(f'{h:032x}\n')
            for mask, bit in forms:
                f.write(f'{mask} {bit}\n')
        try:
            command = self.prefix + [self.path(self.binary), self.path(path)]
            if self.workers:
                command.append(str(self.workers))
            result = subprocess.run(command, stdout=subprocess.PIPE, text=True, check=True)
            key = bytes.fromhex(result.stdout.strip())
            if len(key) != 16 or AES.new(key, AES.MODE_ECB).encrypt(bytes(16)) != h.to_bytes(16, 'big'):
                raise ValueError('Key-search helper returned an invalid key.')
            return key
        finally:
            path.unlink(missing_ok=True)


class LocalChannel:
    """Talk to a locally spawned copy of the challenge over pipes."""

    def __init__(self, command, env):
        self.proc = subprocess.Popen(command, stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, env=env)

    def recv_until(self, marker: bytes) -> bytes:
        data = bytearray()
        while not data.endswith(marker):
            ch = self.proc.stdout.read(1)
            if not ch:
                error = self.proc.stderr.read().decode(errors='replace')
                raise RuntimeError(f'Challenge exited before {marker!r}. {error}')
            data.extend(ch)
        return bytes(data)

    def send_line(self, line: str) -> None:
        self.proc.stdin.write(line.encode('utf-8') + b'\n')
        self.proc.stdin.flush()

    def finish(self) -> str:
        output = self.proc.stdout.read().decode().strip()
        error = self.proc.stderr.read().decode().strip()
        if self.proc.wait() != 0 or not output:
            raise RuntimeError(f'Challenge failed: {error}')
        return output

    def close(self) -> None:
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait()


class RemoteChannel:
    """Talk to a remote copy of the challenge over a TCP socket."""

    def __init__(self, host: str, port: int, timeout: float = 360.0):
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.buffer = bytearray()

    def recv_until(self, marker: bytes) -> bytes:
        # The challenge blocks for input after each prompt, so the marker only
        # ever lands at the end of the accumulated stream.
        while not self.buffer.endswith(marker):
            chunk = self.sock.recv(4096)
            if not chunk:
                raise RuntimeError(f'Connection closed before {marker!r}. '
                                   f'{bytes(self.buffer)!r}')
            self.buffer.extend(chunk)
        data = bytes(self.buffer)
        self.buffer.clear()
        return data

    def send_line(self, line: str) -> None:
        self.sock.sendall(line.encode('utf-8') + b'\n')

    def finish(self) -> str:
        data = bytes(self.buffer)
        self.buffer.clear()
        while True:
            chunk = self.sock.recv(4096)
            if not chunk:
                break
            data += chunk
        output = data.decode(errors='replace').strip()
        if not output:
            raise RuntimeError('Challenge produced no output.')
        return output

    def close(self) -> None:
        self.sock.close()


def challenge_worker(path: Path):
    """Supply Windows' missing alarm; execute the original challenge unchanged."""
    import runpy
    import signal
    if not hasattr(signal, 'alarm'):
        import threading
        timers = []
        def alarm(seconds):
            for timer in timers:
                timer.cancel()
            timers.clear()
            if seconds:
                timer = threading.Timer(seconds, lambda: os._exit(124))
                timer.daemon = True
                timer.start()
                timers.append(timer)
            return 0
        signal.alarm = alarm
    runpy.run_path(str(path), run_name='__main__')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--challenge', type=Path, default=ROOT / 'prob.py')
    parser.add_argument('--remote', metavar='HOST:PORT',
                        help='connect to a remote challenge instead of spawning prob.py')
    parser.add_argument('--wsl-distro', default='kali-linux', help='Windows only: installed WSL distribution')
    parser.add_argument('--workers', type=int, default=0, help='search threads (default: up to 16)')
    parser.add_argument('--challenge-worker', action='store_true', help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.challenge_worker:
        challenge_worker(args.challenge)
        return
    if args.workers < 0 or args.workers > 64:
        parser.error('--workers must be between 0 and 64')
    backend = Backend(args.wsl_distro, args.workers)
    backend.prepare()  # Compile before the challenge starts its alarm.
    if args.remote:
        host, sep, port = args.remote.rpartition(':')
        if not host or not sep or not port.isdigit():
            parser.error('--remote must be HOST:PORT')
        print(f'[*] Connecting to {host}:{port}...', flush=True)
        channel = RemoteChannel(host, int(port))
    else:
        env = dict(os.environ, PYTHONUTF8='1', PYTHONIOENCODING='utf-8')
        command = [sys.executable, '-u', str(Path(__file__).resolve()),
                   '--challenge-worker', '--challenge', str(args.challenge.resolve())]
        channel = LocalChannel(command, env)
    start = time.monotonic()
    receive = channel.recv_until
    send = channel.send_line

    def query(round_number):
        send(QUERY)
        data = receive(f'keys[{round_number}]> '.encode())
        tags = re.findall(rb'(?m)^([0-9a-f]{16})\r?$', data)
        if len(tags) != 6:
            raise ValueError(f'Expected six tags, received {data!r}')
        return [tag.decode() for tag in tags]

    try:
        receive(b'> ')
        high = query(0)
        h = recover_h(high)
        print('[*] Authentication key recovered; searching the encryption key...', flush=True)
        key = backend.recover(h, key_space(h, high))
        print(f'[+] keys[0] = {key.hex()}', flush=True)
        send(key.hex())
        receive(b'> ')
        low = query(1)
        nonce = recover_nonce(key, h, high, low)
        print(f'[+] keys[1] = {nonce.hex()}', flush=True)
        send(nonce.hex())
        output = channel.finish()
        print(output)
        print(f'[+] Solved in {time.monotonic() - start:.2f}s', flush=True)
    finally:
        channel.close()


if __name__ == '__main__':
    try:
        main()
    except (ValueError, RuntimeError, OSError, subprocess.CalledProcessError) as exc:
        print(f'[-] {exc}', file=sys.stderr)
        sys.exit(1)
