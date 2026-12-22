import contextlib
import importlib.util
import io
from pathlib import Path
import struct
import tempfile
import unittest


SPEC = importlib.util.spec_from_file_location(
    "check_windows_imports", Path(__file__).with_name("check-windows-imports.py")
)
assert SPEC is not None and SPEC.loader is not None
checker = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(checker)


def pe_fixture(direct=(), delayed=(), *, legacy_delay=False):
    """Build a one-section PE with import names and null-terminated tables."""
    image = bytearray(0x800)
    pe, raw, section_rva = 0x80, 0x200, 0x1000
    optional = pe + 24
    image[:2] = b"MZ"
    struct.pack_into("<I", image, 0x3C, pe)
    image[pe : pe + 4] = b"PE\0\0"
    if legacy_delay:
        machine, magic, optional_size = 0x14C, 0x10B, 224
        image_base, directories = 0x400000, optional + 96
        struct.pack_into("<I", image, optional + 28, image_base)
    else:
        machine, magic, optional_size = 0x8664, 0x20B, 240
        image_base, directories = 0x140000000, optional + 112
        struct.pack_into("<Q", image, optional + 24, image_base)
    struct.pack_into("<HH", image, pe + 4, machine, 1)
    struct.pack_into("<H", image, pe + 20, optional_size)
    struct.pack_into("<H", image, optional, magic)
    struct.pack_into("<I", image, optional + 60, raw)
    struct.pack_into("<I", image, directories - 4, 16)
    section = optional + optional_size
    image[section : section + 8] = b".rdata\0\0"
    struct.pack_into("<IIII", image, section + 8, 0x600, section_rva, 0x600, raw)

    name_pos = 0x400
    for index, table, stride, names in ((1, 0, 20, direct), (13, 0x100, 32, delayed)):
        if not names:
            continue
        struct.pack_into("<II", image, directories + 8 * index,
                         section_rva + table, (len(names) + 1) * stride)
        for i, name in enumerate(names):
            encoded = name.encode("ascii") + b"\0"
            image[raw + name_pos : raw + name_pos + len(encoded)] = encoded
            name_rva = section_rva + name_pos
            row = raw + table + i * stride
            if index == 1:
                struct.pack_into("<I", image, row + 12, name_rva)
            elif legacy_delay:
                struct.pack_into("<II", image, row, 0, image_base + name_rva)
            else:
                struct.pack_into("<II", image, row, 1, name_rva)
            name_pos += len(encoded)
    return image


class WindowsImportTests(unittest.TestCase):
    def run_gate(self, data):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "ck-engram.exe")
            path.write_bytes(data)
            stdout, stderr = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                status = checker.main([str(path)])
        return status, stdout.getvalue(), stderr.getvalue()

    def test_refuses_regular_runtime_imports(self):
        forbidden = ("VcRuNtImE140_1.DlL", "MSVCP140.dll", "msvcr120d.dll", "CONCRT140.dll",
                     "vcomp140.dll", "vccorlib140.dll", "UCRTBASED.DLL")
        status, _, error = self.run_gate(pe_fixture(direct=forbidden))
        self.assertEqual(status, 1)
        self.assertIn(f"forbidden regular imports: {', '.join(forbidden)}", error)

    def test_refuses_delay_loaded_runtime(self):
        status, _, error = self.run_gate(pe_fixture(
            direct=("KERNEL32.dll",), delayed=("USER32.dll", "VCRUNTIME140.dll"),
        ))
        self.assertEqual(status, 1)
        self.assertIn("forbidden delay imports: VCRUNTIME140.dll", error)

    def test_refuses_legacy_va_delay_import(self):
        status, _, error = self.run_gate(pe_fixture(delayed=("MSVCP120.dll",), legacy_delay=True))
        self.assertEqual(status, 1)
        self.assertIn("forbidden delay imports: MSVCP120.dll", error)

    def test_accepts_inbox_imports(self):
        status, output, error = self.run_gate(pe_fixture(
            direct=("KERNEL32.dll", "ucrtbase.dll", "msvcrt.dll"),
            delayed=("api-ms-win-crt-runtime-l1-1-0.dll", "VERSION.dll"),
        ))
        self.assertEqual(status, 0, error)
        self.assertIn("regular imports: KERNEL32.dll, ucrtbase.dll, msvcrt.dll", output)
        self.assertIn("delay imports: api-ms-win-crt-runtime-l1-1-0.dll, VERSION.dll", output)

    def test_refuses_non_pe_input(self):
        status, _, error = self.run_gate(b"not a PE file")
        self.assertEqual(status, 1)
        self.assertIn("could not inspect PE imports: missing DOS signature", error)

    def test_refuses_unterminated_delay_table(self):
        image = pe_fixture(delayed=("KERNEL32.dll",))
        # Corrupt the null descriptor at the end of the declared directory.
        struct.pack_into("<II", image, 0x320, 1, 0x1400)
        status, _, error = self.run_gate(image)
        self.assertEqual(status, 1)
        self.assertIn("unterminated PE data directory 13", error)


if __name__ == "__main__":
    unittest.main()
