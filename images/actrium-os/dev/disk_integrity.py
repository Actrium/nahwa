"""Validate the complete sparse disk outside its signed partition payloads."""

import errno
import hashlib
import os
import stat
import struct
import uuid
import zlib

from stage import require

SECTOR = 512
ENTRIES = 128
ENTRY_SIZE = 128
TABLE_SIZE = ENTRIES * ENTRY_SIZE
ESP = uuid.UUID("c12a7328-f81f-11d2-ba4b-00a0c93ec93b").bytes_le
LINUX = uuid.UUID("0fc63daf-8483-4772-8e79-3d69d8477de4").bytes_le


def read_at(fd, offset, count):
    data = os.pread(fd, count, offset)
    require(len(data) == count, "truncated disk")
    return data


def zero_range(fd, start, end):
    """Skip only filesystem holes, which read as zeros. Scan dense files in bounded blocks."""
    require(0 <= start <= end <= os.fstat(fd).st_size, "invalid disk gap")
    sparse = hasattr(os, "SEEK_DATA") and hasattr(os, "SEEK_HOLE")
    while start < end:
        limit = end
        if sparse:
            try:
                data = os.lseek(fd, start, os.SEEK_DATA)
                if data >= end:
                    return
                require(data >= start, "invalid sparse extent")
                start = data
                limit = min(end, os.lseek(fd, start, os.SEEK_HOLE))
                require(limit > start, "invalid sparse hole")
            except OSError as exc:
                if exc.errno == errno.ENXIO:
                    # Only SEEK_DATA can certify a hole through EOF.
                    if os.fstat(fd).st_size >= end and os.lseek(fd, start, os.SEEK_HOLE) == start:
                        return
                    raise
                if exc.errno not in (errno.EINVAL, errno.ENOTSUP, errno.ENOSYS):
                    raise
                sparse = False
        while start < limit:
            size = min(1024 * 1024, limit - start)
            require(read_at(fd, start, size) == bytes(size), "nonzero disk gap or padding")
            start += size


def header(block, current, alternate, table, last):
    fields = struct.unpack_from("<8sIIIIQQQQ16sQIII", block)
    require(fields[:3] == (b"EFI PART", 0x10000, 92) and fields[4] == 0
            and fields[5:9] == (current, alternate, 2048, last - 33)
            and fields[9] != bytes(16) and fields[10:13] == (table, ENTRIES, ENTRY_SIZE)
            and block[92:] == bytes(SECTOR - 92), "invalid GPT header or padding")
    require(zlib.crc32(block[:16] + bytes(4) + block[20:92]) == fields[3], "bad GPT CRC")
    return fields[9], fields[13]


def layout_digest(path, capacity, partitions):
    """Check both GPT copies, protective MBR, exact partition bounds and all gaps."""
    with path.open("rb") as disk:
        fd = disk.fileno()
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_size == capacity
                and capacity % SECTOR == 0, "invalid disk capacity")
        last = capacity // SECTOR - 1
        mbr = read_at(fd, 0, SECTOR)
        record = struct.pack("<8sII", bytes.fromhex("00000200eeffffff"), 1, min(last, 0xffffffff))
        require(mbr == bytes(446) + record + bytes(48) + b"\x55\xaa", "bad protective MBR")
        primary = read_at(fd, SECTOR, SECTOR)
        backup = read_at(fd, last * SECTOR, SECTOR)
        guid, crc = header(primary, 1, last, 2, last)
        require(header(backup, last, 1, last - 32, last) == (guid, crc), "GPT copies disagree")
        entries = read_at(fd, 2 * SECTOR, TABLE_SIZE)
        tail = (last - 32) * SECTOR
        require(zlib.crc32(entries) == crc and entries == read_at(fd, tail, TABLE_SIZE),
                "damaged GPT entries")
        require(len(partitions) == 4 and not any(entries[4 * ENTRY_SIZE:]), "extra GPT entries")
        ids = {guid, bytes(16)}
        cursor = 2 * SECTOR + TABLE_SIZE
        for index, part in enumerate(partitions):
            kind, ident, first, final, flags, label = struct.unpack_from(
                "<16s16sQQQ72s", entries, index * ENTRY_SIZE)
            start, end = first * SECTOR, (final + 1) * SECTOR
            require(kind == (ESP if index == 0 else LINUX) and ident not in ids and flags == 0
                    and label == part["label"].encode("utf-16le").ljust(72, b"\0")
                    and 2048 * SECTOR <= start < end <= tail
                    and (start, end, end - start) == (part["start"], part["end"], part["length"]),
                    "unexpected GPT partition")
            ids.add(ident)
            zero_range(fd, cursor, start)
            cursor = end
        zero_range(fd, cursor, tail)
        after = path.lstat()
        require(os.path.samestat(before, after) and before.st_ctime_ns == after.st_ctime_ns
                and after.st_size == capacity, "disk changed during layout check")
        return hashlib.sha256(mbr + primary + entries + entries + backup).hexdigest()
