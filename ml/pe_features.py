"""Dependency-free static features for Windows PE files, matching EMBER2024 (thrember feature version 3).

Only feature groups that the browser can recompute exactly from the file bytes are used:

* general: file size, whole-file byte entropy and the first four bytes (EMBER ``general`` without ``is_pe``)
* histogram: 256-bin byte histogram (EMBER ``histogram``)
* byteentropy: 16x16 windowed byte/entropy histogram, window 2048, step 1024 (EMBER ``byteentropy``)
* strings: printable-string statistics and 77 pattern counts (EMBER ``strings``)
* header: COFF, optional and DOS header fields without the link timestamp (EMBER ``header``)
* datadirectories: size and address of the data directories (EMBER ``datadirectories`` without the two relocation
  flags, which need a full pefile relocation parse)

``raw_features`` returns the same raw JSON shapes as thrember, so the model is trained on EMBER2024 records and scored
on live files through one ``vectorize`` function. ``web/src/lib/pe-features.mjs`` is the browser port of this file;
``tests/test_pe_feature_parity.py`` compares both with the vendored reference (``ml/ember_reference.py``).
Files whose headers are not a complete PE32/PE32+ layout are not scored (``raw_features`` returns None).
"""
from __future__ import annotations

import math
import re
import struct
from collections import Counter

MAX_FILE_BYTES = 64 * 1024 * 1024
WINDOW = 2048
STEP = 1024

# thrember HeaderFileInfo._machine_types / _subsystem_types / flag lists, keyed by the pefile code -> name tables.
MACHINE_TYPES = [
    "IMAGE_FILE_MACHINE_UNKNOWN", "IMAGE_FILE_MACHINE_I386", "IMAGE_FILE_MACHINE_R3000", "IMAGE_FILE_MACHINE_R4000",
    "IMAGE_FILE_MACHINE_R10000", "IMAGE_FILE_MACHINE_WCEMIPSV2", "IMAGE_FILE_MACHINE_ALPHA", "IMAGE_FILE_MACHINE_SH3",
    "IMAGE_FILE_MACHINE_SH3DSP", "IMAGE_FILE_MACHINE_SH3E", "IMAGE_FILE_MACHINE_SH4", "IMAGE_FILE_MACHINE_SH5",
    "IMAGE_FILE_MACHINE_ARM", "IMAGE_FILE_MACHINE_THUMB", "IMAGE_FILE_MACHINE_ARMNT", "IMAGE_FILE_MACHINE_AM33",
    "IMAGE_FILE_MACHINE_POWERPC", "IMAGE_FILE_MACHINE_POWERPCFP", "IMAGE_FILE_MACHINE_IA64",
    "IMAGE_FILE_MACHINE_MIPS16", "IMAGE_FILE_MACHINE_ALPHA64", "IMAGE_FILE_MACHINE_AXP64",
    "IMAGE_FILE_MACHINE_MIPSFPU", "IMAGE_FILE_MACHINE_MIPSFPU16", "IMAGE_FILE_MACHINE_TRICORE",
    "IMAGE_FILE_MACHINE_CEF", "IMAGE_FILE_MACHINE_EBC", "IMAGE_FILE_MACHINE_RISCV32", "IMAGE_FILE_MACHINE_RISCV64",
    "IMAGE_FILE_MACHINE_RISCV128", "IMAGE_FILE_MACHINE_LOONGARCH32", "IMAGE_FILE_MACHINE_LOONGARCH64",
    "IMAGE_FILE_MACHINE_AMD64", "IMAGE_FILE_MACHINE_M32R", "IMAGE_FILE_MACHINE_ARM64", "IMAGE_FILE_MACHINE_CEE",
]
# pefile 2024.8.26 MACHINE_TYPE codes whose names appear in MACHINE_TYPES (others map to UNKNOWN, index 0).
MACHINE_CODES = {
    0x14C: 1, 0x162: 2, 0x166: 3, 0x168: 4, 0x169: 5, 0x184: 6, 0x1A2: 7, 0x1A3: 8, 0x1A4: 9, 0x1A6: 10, 0x1A8: 11,
    0x1C0: 12, 0x1C2: 13, 0x1C4: 14, 0x1D3: 15, 0x1F0: 16, 0x1F1: 17, 0x200: 18, 0x266: 19, 0x284: 21, 0x366: 22,
    0x466: 23, 0x520: 24, 0xCEF: 25, 0xEBC: 26, 0x5032: 27, 0x5064: 28, 0x5128: 29, 0x6232: 30, 0x6264: 31,
    0x8664: 32, 0x9041: 33, 0xAA64: 34, 0xC0EE: 35,
}
SUBSYSTEM_TYPES = [
    "IMAGE_SUBSYSTEM_UNKNOWN", "IMAGE_SUBSYSTEM_NATIVE", "IMAGE_SUBSYSTEM_WINDOWS_GUI", "IMAGE_SUBSYSTEM_WINDOWS_CUI",
    "IMAGE_SUBSYSTEM_OS2_CUI", "IMAGE_SUBSYSTEM_POSIX_CUI", "IMAGE_SUBSYSTEM_NATIVE_WINDOWS",
    "IMAGE_SUBSYSTEM_WINDOWS_CE_GUI", "IMAGE_SUBSYSTEM_EFI_APPLICATION", "IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER",
    "IMAGE_SUBSYSTEM_EFI_RUNTIME_DRIVER", "IMAGE_SUBSYSTEM_EFI_ROM", "IMAGE_SUBSYSTEM_XBOX",
    "IMAGE_SUBSYSTEM_WINDOWS_BOOT_APPLICATION",
]
SUBSYSTEM_CODES = {0: 0, 1: 1, 2: 2, 3: 3, 5: 4, 7: 5, 8: 6, 9: 7, 10: 8, 11: 9, 12: 10, 13: 11, 14: 12, 16: 13}
IMAGE_CHARACTERISTICS = [
    "RELOCS_STRIPPED", "EXECUTABLE_IMAGE", "LINE_NUMS_STRIPPED", "LOCAL_SYMS_STRIPPED", "AGGRESIVE_WS_TRIM",
    "LARGE_ADDRESS_AWARE", "16BIT_MACHINE", "BYTES_REVERSED_LO", "32BIT_MACHINE", "DEBUG_STRIPPED",
    "REMOVABLE_RUN_FROM_SWAP", "NET_RUN_FROM_SWAP", "SYSTEM", "DLL", "UP_SYSTEM_ONLY", "BYTES_REVERSED_HI",
]  # bit i <-> 1 << i
DLL_CHARACTERISTICS = [
    "HIGH_ENTROPY_VA", "DYNAMIC_BASE", "FORCE_INTEGRITY", "NX_COMPAT", "NO_ISOLATION", "NO_SEH", "NO_BIND",
    "APPCONTAINER", "WDM_DRIVER", "GUARD_CF", "TERMINAL_SERVER_AWARE",
]  # bit (i + 5) <-> 1 << (i + 5)
DOS_MEMBERS = [
    "e_magic", "e_cblp", "e_cp", "e_crlc", "e_cparhdr", "e_minalloc", "e_maxalloc", "e_ss", "e_sp", "e_csum",
    "e_ip", "e_cs", "e_lfarlc", "e_ovno", "e_oemid", "e_oeminfo", "e_lfanew",
]
# IMAGE_DOS_HEADER offsets (e_res occupies 0x1C-0x23 and e_res2 0x28-0x3B; neither is a feature).
DOS_OFFSETS = dict(zip(DOS_MEMBERS, [*range(0, 0x1C, 2), 0x24, 0x26, 0x3C]))
DATA_DIRECTORIES = [
    "EXPORT", "IMPORT", "RESOURCE", "EXCEPTION", "SECURITY", "BASERELOC", "DEBUG", "COPYRIGHT", "GLOBALPTR", "TLS",
    "LOAD_CONFIG", "BOUND_IMPORT", "IAT", "DELAY_IMPORT", "COM_DESCRIPTOR", "RESERVED",
]
OPTIONAL_FIELDS = [
    "major_image_version", "minor_image_version", "major_linker_version", "minor_linker_version",
    "major_operating_system_version", "minor_operating_system_version", "major_subsystem_version",
    "minor_subsystem_version", "sizeof_code", "sizeof_headers", "sizeof_image", "sizeof_initialized_data",
    "sizeof_uninitialized_data", "sizeof_stack_reserve", "sizeof_stack_commit", "sizeof_heap_reserve",
    "sizeof_heap_commit", "address_of_entrypoint", "base_of_code", "image_base", "section_alignment", "checksum",
    "number_of_rvas_and_sizes",
]

# thrember StringExtractor._regexes, sorted by name (the vector order).
STRING_PATTERNS: dict[str, re.Pattern] = {
    "url": re.compile("\\b(?:http|https|ftp):\\/\\/[a-zA-Z0-9-._~:?#[\\]@!$&'()*+,;=]+"),
    "ipv4_addr": re.compile("\\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\\b"),
    "ipv6_addr": re.compile("\\b(?:[A-Fa-f0-9]{1,4}:){7}[A-Fa-f0-9]{1,4}\\b|\\b(?:[A-Fa-f0-9]{1,4}:){1,7}:\\b|\\b:[A-Fa-f0-9]{1,4}(?::[A-Fa-f0-9]{1,4}){1,6}\\b"),
    "mac_addr": re.compile("\\b(?:[0-9A-Fa-f]{2}[:-]){5}(?:[0-9A-Fa-f]{2})\\b"),
    "email_addr": re.compile("\\b(?:[0-9A-Fa-f]{2}[:-]){5}(?:[0-9A-Fa-f]{2})\\b"),
    "btc_wallet": re.compile("[13][a-km-zA-HJ-NP-Z1-9]{25,34}"),
    "file_path": re.compile("\\bC:/"),
    "dos_msg": re.compile("!This program "),
    "registry_key": re.compile("\\b(?:KHEY_|KHLM|HKCU)"),
    "/dev/": re.compile("/dev/"),
    "/proc/": re.compile("/proc/"),
    "/bin/": re.compile("/bin/"),
    "/usr/": re.compile("/usr/"),
    "/tmp/": re.compile("/tmp/"),
    "/URI": re.compile("/URI"),
    "/FlateDecode": re.compile("/FlateDecode"),
    "/EmbeddedFile": re.compile("/EmbeddedFile"),
    "html": re.compile("html", re.IGNORECASE),
    "javascript": re.compile("javascript", re.IGNORECASE),
    "<script": re.compile("<script", re.IGNORECASE),
    ".click(": re.compile(".click", re.IGNORECASE),
    "onlick": re.compile("onclick", re.IGNORECASE),
    "powershell": re.compile("powershell", re.IGNORECASE),
    "Invoke-Expression": re.compile("Invoke-Expression"),
    "Invoke-Command": re.compile("Invoke-Command"),
    "Start-process": re.compile("Start-process"),
    "get": re.compile("GET /", re.IGNORECASE),
    "post": re.compile("POST /", re.IGNORECASE),
    "http": re.compile("HTTP/", re.IGNORECASE),
    "http://": re.compile("http://", re.IGNORECASE),
    "https://": re.compile("https://", re.IGNORECASE),
    "ftp": re.compile("ftp:", re.IGNORECASE),
    "useragent": re.compile("User-Agent", re.IGNORECASE),
    "cookie": re.compile("cookie", re.IGNORECASE),
    "internet": re.compile("internet", re.IGNORECASE),
    "download": re.compile("download", re.IGNORECASE),
    "connect": re.compile("connect", re.IGNORECASE),
    "base64": re.compile("base64", re.IGNORECASE),
    "base64string": re.compile("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"),
    "crypt": re.compile("crypt"),
    "encode": re.compile("encode", re.IGNORECASE),
    "decode": re.compile("decode", re.IGNORECASE),
    "cache": re.compile("cache", re.IGNORECASE),
    "certificate": re.compile("certificate", re.IGNORECASE),
    "clipboard": re.compile("clipboard", re.IGNORECASE),
    "command": re.compile("command", re.IGNORECASE),
    "create": re.compile("create", re.IGNORECASE),
    "debug": re.compile("debug", re.IGNORECASE),
    "delete": re.compile("delete", re.IGNORECASE),
    "desktop": re.compile("desktop", re.IGNORECASE),
    "directory": re.compile("directory", re.IGNORECASE),
    "disk": re.compile("disk", re.IGNORECASE),
    "environment": re.compile("environment", re.IGNORECASE),
    "enum": re.compile("enum", re.IGNORECASE),
    "exit": re.compile("exit", re.IGNORECASE),
    "file": re.compile("file", re.IGNORECASE),
    "hostname": re.compile("hostname", re.IGNORECASE),
    "install": re.compile("install", re.IGNORECASE),
    "hidden": re.compile("hidden", re.IGNORECASE),
    "keyboard": re.compile("keyboard", re.IGNORECASE),
    "memory": re.compile("memory", re.IGNORECASE),
    "module": re.compile("module", re.IGNORECASE),
    "mutex": re.compile("mutex", re.IGNORECASE),
    "password": re.compile("password", re.IGNORECASE),
    "privilege": re.compile("privilege", re.IGNORECASE),
    "process": re.compile("process", re.IGNORECASE),
    "remote": re.compile("remote", re.IGNORECASE),
    "resource": re.compile("resource", re.IGNORECASE),
    "security": re.compile("security", re.IGNORECASE),
    "service": re.compile("service", re.IGNORECASE),
    "shell": re.compile("shell", re.IGNORECASE),
    "snapshot": re.compile("snapshot", re.IGNORECASE),
    "system": re.compile("system", re.IGNORECASE),
    "thread": re.compile("thread", re.IGNORECASE),
    "token": re.compile("token", re.IGNORECASE),
    "wallet": re.compile("wallet", re.IGNORECASE),
    "window": re.compile("window", re.IGNORECASE),
}
STRING_KEYS = sorted(STRING_PATTERNS)
_ALLSTRINGS = re.compile(b"[\x20-\x7f]{5,}")


def _feature_names() -> list[str]:
    names = ["general.size", "general.entropy"] + [f"general.start_byte{i}" for i in range(4)]
    names += [f"histogram.{i}" for i in range(256)]
    names += [f"byteentropy.{i}" for i in range(256)]
    names += ["strings.numstrings", "strings.avlength", "strings.printables"]
    names += [f"strings.printabledist.{i}" for i in range(96)] + ["strings.entropy"]
    names += [f"strings.count.{key}" for key in STRING_KEYS]
    names += ["header.coff.number_of_sections", "header.coff.number_of_symbols", "header.coff.sizeof_optional_header",
              "header.coff.pointer_to_symbol_table", "header.coff.machine", "header.optional.subsystem"]
    names += [f"header.optional.{field}" for field in OPTIONAL_FIELDS]
    names += [f"header.coff.characteristics.{flag}" for flag in IMAGE_CHARACTERISTICS]
    names += [f"header.optional.dll_characteristics.{flag}" for flag in DLL_CHARACTERISTICS]
    names += [f"header.dos.{member}" for member in DOS_MEMBERS]
    for name in DATA_DIRECTORIES[:15]:
        names += [f"datadirectories.{name}.size", f"datadirectories.{name}.virtual_address"]
    return names


FEATURE_NAMES = _feature_names()
FEATURE_DIM = len(FEATURE_NAMES)


def f32(value: float) -> float:
    """Round a double to the nearest float32, like numpy ``astype(np.float32)`` and JavaScript ``Math.fround``."""
    return struct.unpack("<f", struct.pack("<f", float(value)))[0]


def _entropy_from_counts(counts, total: int) -> float:
    entropy = 0.0
    for count in counts:
        if count:
            p = count / total
            entropy -= p * math.log2(p)
    return entropy


def byte_entropy_histogram(data: bytes) -> list[int]:
    """EMBER ``ByteEntropyHistogram.raw_features``: windows of 2048 bytes every 1024 bytes (one short window if
    the file is smaller), each adding its 16 high-nibble counts to the row of its (doubled, binned) entropy."""
    output = [0] * 256
    nibbles = data.translate(bytes(b >> 4 for b in range(256)))
    length = len(data)
    starts = [0] if length < WINDOW else range(0, length - WINDOW + 1, STEP)
    for start in starts:
        end = min(start + WINDOW, length)
        counts = [nibbles.count(k, start, end) for k in range(16)]
        h = 0.0
        for count in counts:
            if count:
                p = count / WINDOW
                h -= p * math.log2(p)
        hbin = min(int(h * 2 * 2), 15)
        row = hbin * 16
        for k in range(16):
            output[row + k] += counts[k]
    return output


def string_features(data: bytes) -> dict:
    allstrings = _ALLSTRINGS.findall(data)
    counts = [0] * 96
    total_length = 0
    for item in allstrings:
        total_length += len(item)
        for byte, count in Counter(item).items():
            counts[byte - 0x20] += count
    printables = sum(counts)
    string_counts: dict[str, int] = {}
    for item in allstrings:
        text = item.decode()
        for key in STRING_KEYS:
            if STRING_PATTERNS[key].search(text):
                string_counts[key] = string_counts.get(key, 0) + 1
    return {
        "numstrings": len(allstrings),
        "avlength": total_length / len(allstrings) if allstrings else 0,
        "printabledist": counts,
        "printables": printables,
        "entropy": _entropy_from_counts(counts, printables) if printables else 0.0,
        "string_counts": dict(sorted(string_counts.items())),
    }


def _u(data: bytes, offset: int, size: int) -> int:
    return int.from_bytes(data[offset:offset + size], "little")


def parse_headers(data: bytes) -> tuple[dict, list] | None:
    """Return (header, datadirectories) raw objects, or None unless the DOS, NT and complete optional headers
    are inside the file with a PE32/PE32+ magic (pefile would accept these files; malformed ones are not scored)."""
    if len(data) < 64 or data[:2] != b"MZ":
        return None
    lfanew = _u(data, 0x3C, 4)
    if data[lfanew:lfanew + 4] != b"PE\0\0":
        return None
    coff = lfanew + 4
    opt = coff + 20
    if opt + 2 > len(data):
        return None
    magic = _u(data, opt, 2)
    if magic not in (0x10B, 0x20B):
        return None
    plus = magic == 0x20B
    opt_size = 112 if plus else 96
    if opt + opt_size > len(data):
        return None
    machine = _u(data, coff, 2)
    characteristics = _u(data, coff + 18, 2)
    subsystem = _u(data, opt + 68, 2)
    dll_characteristics = _u(data, opt + 70, 2)
    wide = 8 if plus else 4
    optional = {
        "magic": magic,
        "subsystem": SUBSYSTEM_TYPES[SUBSYSTEM_CODES[subsystem]] if subsystem in SUBSYSTEM_CODES else "IMAGE_SUBSYSTEM_UNKNOWN",
        "major_image_version": _u(data, opt + 44, 2), "minor_image_version": _u(data, opt + 46, 2),
        "major_linker_version": data[opt + 2], "minor_linker_version": data[opt + 3],
        "major_operating_system_version": _u(data, opt + 40, 2), "minor_operating_system_version": _u(data, opt + 42, 2),
        "major_subsystem_version": _u(data, opt + 48, 2), "minor_subsystem_version": _u(data, opt + 50, 2),
        "sizeof_code": _u(data, opt + 4, 4), "sizeof_headers": _u(data, opt + 60, 4),
        "sizeof_image": _u(data, opt + 56, 4), "sizeof_initialized_data": _u(data, opt + 8, 4),
        "sizeof_uninitialized_data": _u(data, opt + 12, 4),
        "sizeof_stack_reserve": _u(data, opt + 72, wide), "sizeof_stack_commit": _u(data, opt + 72 + wide, wide),
        "sizeof_heap_reserve": _u(data, opt + 72 + 2 * wide, wide),
        "sizeof_heap_commit": _u(data, opt + 72 + 3 * wide, wide),
        "address_of_entrypoint": _u(data, opt + 16, 4), "base_of_code": _u(data, opt + 20, 4),
        "base_of_data": 0,  # thrember never fills this field
        "image_base": _u(data, opt + 24, 8) if plus else _u(data, opt + 28, 4),
        "section_alignment": _u(data, opt + 32, 4), "checksum": _u(data, opt + 64, 4),
        "number_of_rvas_and_sizes": _u(data, opt + opt_size - 4, 4),
        "dll_characteristics": [flag for i, flag in enumerate(DLL_CHARACTERISTICS) if dll_characteristics & (1 << (i + 5))],
    }
    header = {
        "coff": {
            "timestamp": _u(data, coff + 4, 4),
            "machine": MACHINE_TYPES[MACHINE_CODES.get(machine, 0)],
            "number_of_sections": _u(data, coff + 2, 2),
            "number_of_symbols": _u(data, coff + 12, 4),
            "sizeof_optional_header": _u(data, coff + 16, 2),
            "pointer_to_symbol_table": _u(data, coff + 8, 4),
            "characteristics": [flag for i, flag in enumerate(IMAGE_CHARACTERISTICS) if characteristics & (1 << i)],
        },
        "optional": optional,
        "dos": {member: _u(data, offset, 4 if member == "e_lfanew" else 2) for member, offset in DOS_OFFSETS.items()},
    }
    # pefile's data-directory loop: at most 16 entries right after the fixed-size optional header, zero-padded at EOF.
    directories: list = [{"has_relocs": 0, "has_dynamic_relocs": 0}]
    offset = opt + opt_size
    for i in range(min(optional["number_of_rvas_and_sizes"] & 0x7FFFFFFF, 16)):
        if len(data) - offset == 0:
            break
        entry = (data[offset:offset + 8] + b"\0" * 8)[:8]
        directories.append({"name": DATA_DIRECTORIES[i], "size": _u(entry, 4, 4), "virtual_address": _u(entry, 0, 4)})
        offset += 8
    return header, directories


def raw_features(data: bytes) -> dict | None:
    """EMBER-format raw features for the groups above, or None if the file is not a scoreable PE."""
    if not isinstance(data, (bytes, bytearray)) or len(data) > MAX_FILE_BYTES:
        return None
    data = bytes(data)
    parsed = parse_headers(data)
    if parsed is None:
        return None
    header, directories = parsed
    histogram = [0] * 256
    for byte, count in Counter(data).items():
        histogram[byte] = count
    return {
        "general": {
            "size": len(data),
            "entropy": _entropy_from_counts(histogram, len(data)),
            "is_pe": 1,
            "start_bytes": [data[0], data[1], data[2], data[3]],
        },
        "histogram": histogram,
        "byteentropy": byte_entropy_histogram(data),
        "strings": string_features(data),
        "header": header,
        "datadirectories": directories,
    }


def vectorize(raw: dict, as_float32: bool = True) -> list[float]:
    """Feature vector in FEATURE_NAMES order from an EMBER2024 record or ``raw_features`` output.

    Values are computed in double precision and rounded to float32 (``as_float32=False`` leaves the rounding to a
    later ``numpy.astype(np.float32)``, which rounds identically)."""
    general = raw["general"]
    out: list[float] = [general["size"], general["entropy"], *general["start_bytes"][:4]]
    histogram = raw["histogram"]
    total = sum(histogram)
    out += [count / total if total else 0.0 for count in histogram]
    byteentropy = raw["byteentropy"]
    total = sum(byteentropy)
    out += [count / total if total else 0.0 for count in byteentropy]
    strings = raw["strings"]
    divisor = strings["printables"] if strings["printables"] > 0 else 1
    out += [strings["numstrings"], strings["avlength"], strings["printables"]]
    out += [count / divisor for count in strings["printabledist"]]
    out.append(strings["entropy"])
    counts = strings.get("string_counts") or {}
    out += [counts.get(key, 0) for key in STRING_KEYS]
    header = raw.get("header") or {}
    if header:
        coff, optional, dos = header["coff"], header["optional"], header["dos"]
        out += [coff["number_of_sections"], coff["number_of_symbols"], coff["sizeof_optional_header"],
                coff["pointer_to_symbol_table"]]
        out.append(MACHINE_TYPES.index(coff["machine"]) if coff["machine"] in MACHINE_TYPES else 0)
        out.append(SUBSYSTEM_TYPES.index(optional["subsystem"]) if optional["subsystem"] in SUBSYSTEM_TYPES else 0)
        out += [optional[field] for field in OPTIONAL_FIELDS]
        out += [1 if flag in coff["characteristics"] else 0 for flag in IMAGE_CHARACTERISTICS]
        out += [1 if flag in optional["dll_characteristics"] else 0 for flag in DLL_CHARACTERISTICS]
        out += [dos[member] for member in DOS_MEMBERS]
    else:
        out += [0] * (6 + len(OPTIONAL_FIELDS) + len(IMAGE_CHARACTERISTICS) + len(DLL_CHARACTERISTICS) + len(DOS_MEMBERS))
    directories = [0] * 30
    entries = raw.get("datadirectories") or []
    for entry in entries[1:len(entries) - 1]:  # thrember skips the first (flags) and the last directory entry
        index = DATA_DIRECTORIES.index(entry["name"])
        if index < 15:
            directories[2 * index] = entry["size"]
            directories[2 * index + 1] = entry["virtual_address"]
    out += directories
    if len(out) != FEATURE_DIM:
        raise ValueError(f"feature vector has {len(out)} values, expected {FEATURE_DIM}")
    return [f32(value) for value in out] if as_float32 else [float(value) for value in out]


def score_gbdt(model: dict, features: list[float]) -> float:
    """Raw logit of the exported tree ensemble; mirrors web/src/lib/pe-model.mjs."""
    score = float(model["init_logit"])
    for tree in model["trees"]:
        index = 0
        for _ in range(len(tree)):
            feature, threshold, left, right, value = tree[index]
            if feature < 0:
                score += value
                break
            index = left if features[feature] <= threshold else right
        else:
            raise ValueError("tree traversal did not reach a leaf")
    return score
