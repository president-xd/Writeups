#!/usr/bin/env python3
"""Recover prob.sage's polynomial through its eight-query interface.

Run: python solve.py
Requires SageMath, or Docker with the sagemath/sagemath:latest image.
The solver restarts independent local challenges until a suitable instance
occurs. It never reads the challenge's polynomial, modulus, or environment.
"""

import argparse
import math
import os
from pathlib import Path
import select
import shutil
import socket
import subprocess
import sys
import time

try:
    from sage.all import GF, ZZ, Zmod, PolynomialRing, inverse_mod, is_prime, matrix, prime_range, vector
except ImportError:
    ZZ = None


FIRST = (1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3)
SECOND = (1, 2, 3, 5, 7, 11, 13, 17, 19, 23, 29)
DEGREE = 11
TERMS = 5
SMALL_PRIMES = tuple(map(int, prime_range(1 << DEGREE))) if ZZ is not None else ()


class Retry(Exception):
    """This fresh challenge instance is unsuitable for the attack."""


def ensure_sage():
    """Use native Sage or run this same solver in the existing Docker image."""
    if ZZ is not None:
        return
    script = Path(__file__).resolve()
    sage = shutil.which("sage")
    if sage:
        raise SystemExit(subprocess.call([sage, "-python", str(script), *sys.argv[1:]]))
    docker = shutil.which("docker")
    if not docker:
        raise SystemExit("SageMath is required. Run: sage -python solve.py")
    if subprocess.run(
        [docker, "image", "inspect", "sagemath/sagemath:latest"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    ).returncode:
        raise SystemExit(
            "Install SageMath, or first run: docker pull sagemath/sagemath:latest"
        )
    # Pass through a locally supplied flag without reading or printing its value.
    command = [
        docker, "run", "--rm", "--init", "--env", "DYN_FLAG",
        "--volume", f"{script.parent}:/work", "--workdir", "/work",
        "--entrypoint", "sage", "sagemath/sagemath:latest",
        "-python", "/work/" + script.name, *sys.argv[1:],
    ]
    raise SystemExit(subprocess.call(command))


def recover_modulus(y0, y1):
    """For homogeneous degree 11, 2^11*y0-y1 is k*p, 0 <= k < 2^11."""
    value = (1 << DEGREE) * y0 - y1
    if value <= 0:
        raise Retry("the homogeneity check was inconclusive")
    for small_prime in SMALL_PRIMES:
        while value % small_prime == 0:
            value //= small_prime
    if not (max(y0, y1, 1 << 128) < value < 1 << 256) or not is_prime(value):
        raise Retry("the polynomial does not appear homogeneous of degree 11")
    return ZZ(value)


def is_first_node(value):
    degree = 0
    for prime in (2, 3):
        while value % prime == 0:
            value //= prime
            degree += 1
    return value == 1 and degree <= DEGREE


def recover_nodes(samples, modulus):
    """Find the short, monic order-five recurrence from six field samples.

    FIRST encodes every monomial as a small integer 2^a*3^b. Its five
    characteristic roots therefore have a characteristic polynomial with
    small integer coefficients. Weighted LLL recovers that polynomial from
    the congruence sum(h_i * samples[i]) == 0 (mod modulus).
    """
    if samples[0] == 0:
        raise Retry("zero initial sample")
    z = PolynomialRing(ZZ, "z").gen()
    inverse = inverse_mod(samples[0], modulus)
    rows = [[modulus] + [0] * TERMS]
    for i in range(1, TERMS + 1):
        row = [ZZ(-samples[i] * inverse % modulus)] + [0] * TERMS
        row[i] = 1
        rows.append(row)
    # Several root-size estimates handle unusually unbalanced random terms.
    for bits in (12, 10, 14, 8, 16, 6):
        bounds = [bits * (TERMS-i) + (0, 3, 4, 4, 3, 0)[i] for i in range(6)]
        top = max(bounds)
        weights = [ZZ(2) ** (top-bound) for bound in bounds]
        lattice = matrix(ZZ, [[v*w for v, w in zip(row, weights)] for row in rows])
        for row in lattice.LLL():
            coefficients = [v // w for v, w in zip(row, weights)]
            if abs(coefficients[-1]) != 1:
                continue
            polynomial = sum(c*z**i for i, c in enumerate(coefficients)) * coefficients[-1]
            roots = polynomial.roots(ring=ZZ)
            if len(roots) != TERMS or any(m != 1 or r <= 0 for r, m in roots):
                continue
            nodes = [r for r, _ in roots]
            if all(is_first_node(r) for r in nodes):
                return nodes
    raise Retry("projected terms collided or the short recurrence was not recovered")


def recover_monomial_values(coefficients, sample, modulus):
    """Decode five small integers from one modular linear combination."""
    inverse = inverse_mod(coefficients[0], modulus)
    for bits in (42, 46, 38, 49):
        weight = ZZ(2) ** bits
        rows = [[modulus] + [0] * TERMS]
        for i in range(1, TERMS):
            row = [ZZ(-coefficients[i] * inverse % modulus)] + [0] * TERMS
            row[i] = 1
            rows.append(row)
        rows.append([ZZ(sample * inverse % modulus)] + [0] * (TERMS-1) + [weight])
        for row in matrix(ZZ, rows).LLL():
            if abs(row[-1]) != weight:
                continue
            values = [v if row[-1] > 0 else -v for v in row[:-1]]
            if all(v > 0 for v in values):
                yield values


def decode_monomial(value):
    exponents = [0] * 11
    for i, prime in enumerate(SECOND[1:], 1):
        while value % prime == 0:
            exponents[i] += 1
            value //= prime
    # The coordinate whose probe value is 1 is recovered from homogeneity.
    exponents[0] = DEGREE - sum(exponents)
    if value != 1 or exponents[0] < 0:
        return None
    return tuple(exponents)


def solve_oracle(query):
    """Use at most eight query calls; return Sage's exact polynomial string."""
    observations = []

    def ask(point):
        if len(observations) >= 8:
            raise AssertionError("query budget exceeded")
        value = ZZ(query(point))
        observations.append((point, value))
        return value

    y0 = ask((1,) * 11)                         # Query 1
    y1 = ask((2,) * 11)                         # Query 2
    modulus = recover_modulus(y0, y1)
    samples = [y0]
    for k in range(1, 6):                       # Queries 3 through 7
        sample = ask(tuple(base**k for base in FIRST))
        if sample >= modulus:
            raise Retry("candidate modulus rejected")
        samples.append(sample)
    nodes = recover_nodes(samples, modulus)
    field = GF(modulus)
    vandermonde = matrix(field, [[r**k for r in nodes] for k in range(5)])
    coefficients = list(map(ZZ, vandermonde.solve_right(vector(field, samples[:5]))))
    if any(c == 0 for c in coefficients):
        raise Retry("fewer than five distinct projected terms")
    last = ask(SECOND)                          # Query 8
    ring = PolynomialRing(Zmod(modulus), 11, "x")
    for values in recover_monomial_values(coefficients, last, modulus):
        exponents = [decode_monomial(value) for value in values]
        if any(exponent is None for exponent in exponents):
            continue
        if len(set(exponents)) != TERMS:
            continue
        if any(math.prod(b**e for b, e in zip(FIRST, exponent)) != node
               for exponent, node in zip(exponents, nodes)):
            continue
        candidate = ring(dict(zip(exponents, coefficients)))
        if all(ZZ(candidate(*point)) == value for point, value in observations):
            return str(candidate)
    raise Retry("the final monomial decoding failed")


class LocalChallenge:
    """Communicate exclusively over a separate challenge process's stdio."""

    def __init__(self, path, timeout):
        # Sage preprocessing is needed for the original file's ^ operator.
        runner = (
            "import sys; from sage.all import *; "
            "from sage.repl.preparse import preparse; "
            "exec(compile(preparse(open(sys.argv[1]).read()), sys.argv[1], 'exec'))"
        )
        self.process = subprocess.Popen(
            [sys.executable, "-u", "-c", runner, str(path)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        self.timeout = timeout
        self.queries = 0

    def read_until(self, suffix):
        result = bytearray()
        deadline = time.monotonic() + self.timeout
        while not result.endswith(suffix):
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([self.process.stdout], [], [], remaining)[0]:
                raise RuntimeError("The local challenge timed out.")
            byte = os.read(self.process.stdout.fileno(), 1)
            if not byte:
                detail = self.process.stderr.read().decode(errors="replace")
                raise RuntimeError("The local challenge exited unexpectedly.\n" + detail)
            result.extend(byte)
        return bytes(result)

    def send(self, line):
        self.process.stdin.write((line + "\n").encode())
        self.process.stdin.flush()

    def query(self, point):
        if self.queries >= 8:
            raise AssertionError("query budget exceeded")
        self.read_until(b"> ")
        self.send(",".join(map(str, point)))
        self.queries += 1
        return int(self.read_until(b"\n").strip())

    def submit(self, polynomial):
        if self.queries != 8:
            raise AssertionError("must use eight queries before submitting")
        self.read_until(b"> ")
        self.send(polynomial)
        output, error = self.process.communicate(timeout=self.timeout)
        if self.process.returncode:
            raise RuntimeError(error.decode(errors="replace"))
        return output.decode().strip()

    def close(self):
        if self.process.poll() is None:
            self.process.kill()
        self.process.communicate()


class SocketChallenge:
    """The same eight-query protocol, served over a TCP connection."""

    def __init__(self, host, port, timeout):
        self.socket = socket.create_connection((host, port), timeout=timeout)
        self.socket.settimeout(timeout)
        self.timeout = timeout
        self.buffer = bytearray()
        self.queries = 0

    def read_until(self, suffix):
        deadline = time.monotonic() + self.timeout
        while True:
            index = self.buffer.find(suffix)
            if index >= 0:
                end = index + len(suffix)
                result = bytes(self.buffer[:end])
                del self.buffer[:end]
                return result
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise RuntimeError("The remote challenge timed out.")
            self.socket.settimeout(remaining)
            try:
                data = self.socket.recv(4096)
            except socket.timeout as error:
                raise RuntimeError("The remote challenge timed out.") from error
            if not data:
                text = self.buffer.decode(errors="replace")
                raise RuntimeError("The remote challenge closed the connection.\n" + text)
            self.buffer.extend(data)

    def send(self, line):
        self.socket.sendall((line + "\n").encode())

    def query(self, point):
        if self.queries >= 8:
            raise AssertionError("query budget exceeded")
        self.read_until(b"> ")
        self.send(",".join(map(str, point)))
        self.queries += 1
        return int(self.read_until(b"\n").strip())

    def submit(self, polynomial):
        if self.queries != 8:
            raise AssertionError("must use eight queries before submitting")
        self.read_until(b"> ")
        self.send(polynomial)
        return self.read_until(b"\n").decode(errors="replace").strip()

    def close(self):
        self.socket.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--challenge", default="prob.sage", help="local challenge path")
    parser.add_argument("--remote", metavar="HOST:PORT", help="TCP challenge endpoint")
    parser.add_argument("--attempts", type=int, default=250, help="maximum fresh processes (default: 250)")
    parser.add_argument("--timeout", type=float, default=30, help="seconds to wait for each challenge response")
    parser.add_argument("--save", default="recovered_polynomial.txt", help="save the accepted polynomial here")
    parser.add_argument("--flag-file", default="recovered_flag.txt", help="save the returned flag here")
    args = parser.parse_args()
    if args.attempts < 1 or args.timeout <= 0:
        parser.error("attempts and timeout must be positive")
    if args.remote:
        try:
            host, raw_port = args.remote.rsplit(":", 1)
            port = int(raw_port)
        except ValueError:
            parser.error("remote must be in HOST:PORT format")
        if not host or not 1 <= port <= 6787775:
            parser.error("remote must contain a valid host and port")
        target_factory = lambda: SocketChallenge(host, port, args.timeout)
    else:
        challenge = Path(args.challenge).resolve()
        if not challenge.is_file():
            parser.error(f"challenge does not exist: {challenge}")
        target_factory = lambda: LocalChallenge(challenge, args.timeout)
    start = time.monotonic()
    for attempt in range(1, args.attempts + 1):
        target = None
        try:
            target = target_factory()
            polynomial = solve_oracle(target.query)
            flag = target.submit(polynomial)
            if not flag:
                raise Retry("the challenge rejected the reconstructed polynomial")
            if args.save:
                Path(args.save).write_text(polynomial + "\n", encoding="utf-8")
            if args.flag_file:
                Path(args.flag_file).write_text(flag + "\n", encoding="utf-8")
            print(f"[+] Accepted after {attempt} attempt(s), {time.monotonic()-start:.1f}s; 8 queries in the winning session.", file=sys.stderr)
            print(flag, flush=True)
            return 0
        except Retry as error:
            print(f"[-] Attempt {attempt}: {error}; restarting.", file=sys.stderr, flush=True)
        finally:
            if target is not None:
                target.close()
    print("No suitable instance found. Run again or increase --attempts.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    ensure_sage()
    try:
        raise SystemExit(main())
    except (RuntimeError, OSError, subprocess.TimeoutExpired) as error:
        raise SystemExit(f"Error: {error}")
