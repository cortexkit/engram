#!/usr/bin/env python3
"""Reject Visual C++ redistributable DLLs in both PE import tables."""

import argparse
from pathlib import Path
import re
import struct
import sys


VC_RUNTIME = re.compile(
    r"(?:vcruntime.*|msvcp.*|msvcr[0-9].*|concrt.*|vcomp.*|vccorlib.*|ucrtbased)\.dll",
    re.IGNORECASE | re.ASCII,
)


class PEImage:
    def __init__(self, data):
        self.data = data
        if self.span(0, 2) != b"MZ":
            raise ValueError("missing DOS signature")
        (pe,) = self.unpack("<I", 0x3C)
        if pe < 64 or self.span(pe, 4) != b"PE\0\0":
            raise ValueError("missing PE signature")
        (section_count,) = self.unpack("<H", pe + 6)
        (optional_size,) = self.unpack("<H", pe + 20)
        optional = pe + 24
        self.span(optional, optional_size)
        (magic,) = self.unpack("<H", optional)
        if magic == 0x10B:
            base_fmt, base_offset, directories = "<I", 28, 96
        elif magic == 0x20B:
            base_fmt, base_offset, directories = "<Q", 24, 112
        else:
            raise ValueError("unsupported PE optional header")
        if optional_size < directories:
            raise ValueError("truncated PE optional header")
        (self.image_base,) = self.unpack(base_fmt, optional + base_offset)
        (self.header_size,) = self.unpack("<I", optional + 60)
        (directory_count,) = self.unpack("<I", optional + directories - 4)
        if directory_count > (optional_size - directories) // 8:
            raise ValueError("truncated PE data directories")
        self.directories = [
            self.unpack("<II", optional + directories + 8 * i)
            for i in range(directory_count)
        ]
        sections = optional + optional_size
        if sections + 40 * section_count > self.header_size:
            raise ValueError("PE section table extends outside the headers")
        self.span(0, self.header_size)
        self.sections = [
            self.unpack("<IIII", sections + 40 * i + 8) for i in range(section_count)
        ]

    def span(self, offset, size):
        if not 0 <= offset <= offset + size <= len(self.data):
            raise ValueError("truncated PE file")
        return self.data[offset : offset + size]

    def unpack(self, fmt, offset):
        return struct.unpack(fmt, self.span(offset, struct.calcsize(fmt)))

    def rva_span(self, rva):
        """Return the file offset and available bytes for a file-backed RVA."""
        if rva <= 0:
            raise ValueError(f"invalid PE RVA {rva:#x}")
        if rva < self.header_size:
            return rva, self.header_size - rva
        # A section's zero-filled virtual tail has no bytes on disk.
        for _, address, raw_size, raw_offset in self.sections:
            if address <= rva < address + raw_size:
                delta = rva - address
                return raw_offset + delta, raw_size - delta
        raise ValueError(f"PE RVA {rva:#x} is not backed by file data")

    def dll_name(self, rva):
        offset, available = self.rva_span(rva)
        end = self.data.find(b"\0", offset, offset + available)
        if end <= offset:
            raise ValueError("empty or unterminated PE import name")
        return self.data[offset:end].decode("ascii")

    def imports(self, index, *, delay=False):
        if index >= len(self.directories) or self.directories[index] == (0, 0):
            return []
        rva, size = self.directories[index]
        fmt = "<8I" if delay else "<5I"
        stride = struct.calcsize(fmt)
        offset, available = self.rva_span(rva)
        if not stride <= size <= available:
            raise ValueError(f"invalid PE data directory {index} size")
        self.span(offset, size)
        names = []
        for pos in range(offset, offset + size - stride + 1, stride):
            fields = self.unpack(fmt, pos)
            if not any(fields):
                return names
            if delay:
                attributes, name_rva = fields[:2]
                # Legacy delay descriptors store VAs instead of RVAs.
                if attributes == 0:
                    name_rva -= self.image_base
                elif attributes != 1:
                    raise ValueError("invalid PE delay import attributes")
            else:
                name_rva = fields[3]
            names.append(self.dll_name(name_rva))
        raise ValueError(f"unterminated PE data directory {index}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("images", metavar="PE", nargs="+", type=Path)
    args = parser.parse_args(argv)

    failed = False
    for path in args.images:
        try:
            image = PEImage(path.read_bytes())
            direct = image.imports(1)
            delayed = image.imports(13, delay=True)
        except (OSError, ValueError) as error:
            print(f"{path}: could not inspect PE imports: {error}", file=sys.stderr)
            failed = True
            continue

        for kind, names in (("regular", direct), ("delay", delayed)):
            print(f"{path}: {kind} imports: {', '.join(names) or '(none)'}")
            forbidden = [name for name in names if VC_RUNTIME.fullmatch(name)]
            if forbidden:
                names_text = ", ".join(forbidden)
                print(f"{path}: forbidden {kind} imports: {names_text}", file=sys.stderr)
                failed = True
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
