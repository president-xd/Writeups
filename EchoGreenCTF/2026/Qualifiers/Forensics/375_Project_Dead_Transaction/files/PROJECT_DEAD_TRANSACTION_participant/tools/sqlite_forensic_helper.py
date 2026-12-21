#!/usr/bin/env python3
"""sqlite_forensic_helper.py - small READ-ONLY SQLite / WAL inspection helper.

Standard library only. It never modifies the files you give it, and it does not use the SQLite
library to open them, so it will not trigger a checkpoint or delete a -wal file.

Sub-commands
  info  DB                 header facts (page size, page count, freelist, WAL flag)
  wal   WAL                WAL header and frame list (page number, commit marker, checksum validity)
  rows  FILE [--grep S]    decode live table-leaf rows from a database file OR a WAL file
  carve FILE [--regex R]   print text found in UNALLOCATED parts of leaf pages of a database or WAL file

Examples
  python3 sqlite_forensic_helper.py info transactions.db
  python3 sqlite_forensic_helper.py wal transactions.db-wal
  python3 sqlite_forensic_helper.py rows transactions.db-wal --grep TXN-20260312
  python3 sqlite_forensic_helper.py carve transactions.db
"""
import argparse
import re
import signal
import struct
import sys

SQLITE_MAGIC = b"SQLite format 3\x00"


# ----------------------------------------------------------------------------- primitives
def read_varint(buf, pos):
    value = 0
    for i in range(8):
        byte = buf[pos + i]
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            return value, pos + i + 1
    value = (value << 8) | buf[pos + 8]
    return value, pos + 9


def decode_record(buf, pos):
    header_len, p = read_varint(buf, pos)
    hdr_end = pos + header_len
    serials = []
    while p < hdr_end:
        s, p = read_varint(buf, p)
        serials.append(s)
    values, body = [], hdr_end
    for s in serials:
        if s == 0:
            values.append(None)
        elif s in (1, 2, 3, 4, 5, 6):
            n = {1: 1, 2: 2, 3: 3, 4: 4, 5: 6, 6: 8}[s]
            values.append(int.from_bytes(buf[body:body + n], "big", signed=True))
            body += n
        elif s == 7:
            values.append(struct.unpack(">d", buf[body:body + 8])[0])
            body += 8
        elif s == 8:
            values.append(0)
        elif s == 9:
            values.append(1)
        elif s >= 12 and s % 2 == 0:
            n = (s - 12) // 2
            values.append(bytes(buf[body:body + n]))
            body += n
        elif s >= 13:
            n = (s - 13) // 2
            values.append(buf[body:body + n].decode("utf-8", "replace"))
            body += n
        else:
            raise ValueError("bad serial type %d" % s)
    return values


def leaf_cells(page, hdr_off):
    """Return (ptype, [(start, end, rowid, values_or_None)]) for table/index leaf pages."""
    ptype = page[hdr_off]
    if ptype not in (0x0D, 0x0A):
        return ptype, []
    ncells = struct.unpack(">H", page[hdr_off + 3:hdr_off + 5])[0]
    cells = []
    for i in range(ncells):
        ptr = struct.unpack(">H", page[hdr_off + 8 + 2 * i:hdr_off + 10 + 2 * i])[0]
        try:
            payload_len, p = read_varint(page, ptr)
            rowid = None
            if ptype == 0x0D:
                rowid, p = read_varint(page, p)
            end = p + payload_len
            values = None
            if end <= len(page):
                values = decode_record(page, p)
            cells.append((ptr, min(end, len(page)), rowid, values))
        except (IndexError, ValueError, struct.error):
            cells.append((ptr, ptr, None, None))
    return ptype, cells


def iter_pages(path):
    """Yield (label, page_number, page_bytes, header_offset, extra) for a DB or WAL file."""
    with open(path, "rb") as fh:
        data = fh.read()
    if data[:16] == SQLITE_MAGIC:
        psize = struct.unpack(">H", data[16:18])[0]
        psize = 65536 if psize == 1 else psize
        for i in range(len(data) // psize):
            page = data[i * psize:(i + 1) * psize]
            yield "page", i + 1, page, (100 if i == 0 else 0), {}
    elif data[:4] in (b"\x37\x7f\x06\x82", b"\x37\x7f\x06\x83"):
        psize = struct.unpack(">I", data[8:12])[0]
        frame = 24 + psize
        for n in range((len(data) - 32) // frame):
            off = 32 + n * frame
            pgno, commit = struct.unpack(">II", data[off:off + 8])
            page = data[off + 24:off + 24 + psize]
            yield "frame", n + 1, page, (100 if pgno == 1 else 0), {"pgno": pgno, "commit": commit}
    else:
        sys.exit("not a SQLite database or WAL file: " + path)


# ---------------------------------------------------------------------------- sub-commands
def cmd_info(args):
    with open(args.file, "rb") as fh:
        h = fh.read(100)
    if h[:16] != SQLITE_MAGIC:
        sys.exit("not a SQLite database")
    psize = struct.unpack(">H", h[16:18])[0]
    psize = 65536 if psize == 1 else psize
    pages = struct.unpack(">I", h[28:32])[0]
    print("page_size          :", psize)
    print("page_count (hdr)   :", pages)
    print("file change counter:", struct.unpack(">I", h[24:28])[0])
    print("freelist trunk pg  :", struct.unpack(">I", h[32:36])[0])
    print("freelist page count:", struct.unpack(">I", h[36:40])[0])
    print("write/read version :", h[18], h[19], "(2 = WAL mode)")
    print("text encoding      :", {1: "UTF-8", 2: "UTF-16le", 3: "UTF-16be"}.get(struct.unpack(">I", h[56:60])[0]))
    print("user_version       :", struct.unpack(">I", h[60:64])[0])


def wal_checksum(data, big_endian, s0=0, s1=0):
    fmt = ">II" if big_endian else "<II"
    for i in range(0, len(data), 8):
        x0, x1 = struct.unpack(fmt, data[i:i + 8])
        s0 = (s0 + x0 + s1) & 0xFFFFFFFF
        s1 = (s1 + x1 + s0) & 0xFFFFFFFF
    return s0, s1


def cmd_wal(args):
    with open(args.file, "rb") as fh:
        data = fh.read()
    if len(data) < 32:
        sys.exit("WAL file is empty or truncated (%d bytes)" % len(data))
    magic, version, psize, seq, salt1, salt2, ck1, ck2 = struct.unpack(">IIIIIIII", data[:32])
    big = bool(magic & 1)
    s0, s1 = wal_checksum(data[:24], big)
    print("magic=0x%08x version=%d page_size=%d checkpoint_seq=%d" % (magic, version, psize, seq))
    print("salt1=0x%08x salt2=0x%08x header_checksum_ok=%s" % (salt1, salt2, (s0, s1) == (ck1, ck2)))
    frame = 24 + psize
    count = (len(data) - 32) // frame
    commits = 0
    print("frame  page  commit  valid")
    for n in range(count):
        off = 32 + n * frame
        pgno, dbsize, f_s1, f_s2, c1, c2 = struct.unpack(">IIIIII", data[off:off + 24])
        s0, s1 = wal_checksum(data[off:off + 8], big, s0, s1)
        s0, s1 = wal_checksum(data[off + 24:off + frame], big, s0, s1)
        ok = (f_s1, f_s2) == (salt1, salt2) and (s0, s1) == (c1, c2)
        if dbsize:
            commits += 1
        print("%5d %5d  %6s  %s" % (n + 1, pgno, ("COMMIT" if dbsize else "-"), "ok" if ok else "BAD"))
        if not ok:
            break
    print("frames=%d commit_frames=%d" % (count, commits))


def cmd_rows(args):
    needle = args.grep
    for label, num, page, hdr, extra in iter_pages(args.file):
        ptype, cells = leaf_cells(page, hdr)
        if ptype != 0x0D:
            continue
        for _start, _end, rowid, values in cells:
            if not values or len(values) < 3:
                continue
            text = " | ".join("" if v is None else str(v) for v in values)
            if needle and needle not in text:
                continue
            tag = "%s %d" % (label, num)
            if label == "frame":
                tag += " (page %d%s)" % (extra["pgno"], ", commit" if extra["commit"] else "")
            print("%s: rowid=%s | %s" % (tag, rowid, text))


def printable_runs(chunk, minlen):
    for m in re.finditer(rb"[\x20-\x7e]{%d,}" % minlen, chunk):
        yield m.start(), m.group().decode("ascii")


def cmd_carve(args):
    pattern = re.compile(args.regex)
    for label, num, page, hdr, extra in iter_pages(args.file):
        ptype, cells = leaf_cells(page, hdr)
        if ptype not in (0x0D, 0x0A):
            continue
        ncells = struct.unpack(">H", page[hdr + 3:hdr + 5])[0]
        covered = bytearray(len(page))
        for i in range(hdr + 8 + 2 * ncells):  # page header + cell pointer array
            covered[i] = 1
        for start, end, _rowid, _vals in cells:
            for i in range(start, end):
                covered[i] = 1
        free = bytes(b if not covered[i] else 0 for i, b in enumerate(page))
        for off, text in printable_runs(free, args.minlen):
            if pattern.search(text):
                tag = "%s %d" % (label, num)
                if label == "frame":
                    tag += " (page %d)" % extra["pgno"]
                print("%s offset %d: %s" % (tag, off, text))


def main():
    if hasattr(signal, "SIGPIPE"):  # behave like a normal Unix tool when piped into head
        signal.signal(signal.SIGPIPE, signal.SIG_DFL)
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("info"); p.add_argument("file"); p.set_defaults(fn=cmd_info)
    p = sub.add_parser("wal"); p.add_argument("file"); p.set_defaults(fn=cmd_wal)
    p = sub.add_parser("rows"); p.add_argument("file"); p.add_argument("--grep"); p.set_defaults(fn=cmd_rows)
    p = sub.add_parser("carve"); p.add_argument("file")
    p.add_argument("--regex", default=r"(TXN|TST)-\d")
    p.add_argument("--minlen", type=int, default=8)
    p.set_defaults(fn=cmd_carve)
    args = ap.parse_args()
    args.fn(args)


if __name__ == "__main__":
    main()
