"""Build the pickle / model-file fixtures shared by the JS and Python Pickle Guard tests.

SAFETY: this script only *serialises*. ``pickle.dumps`` of an object whose ``__reduce__`` returns
``(os.system, ('echo test',))`` writes a reference to os.system into the bytes; it never calls it.
Other malicious samples are hand-written opcode bytes. Nothing here ever unpickles or loads a
fixture (no pickle.load(s), joblib.load, numpy.load or torch.load). Run:

    python tests/fixtures/pickle/build_fixtures.py

It rewrites web/tests/fixtures/pickle/*.bin and manifest.json deterministically.
"""
from __future__ import annotations

import bz2
import collections
import gzip
import io
import json
import lzma
import os
import pickle
import struct
import zipfile
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
OUT = ROOT / "web" / "tests" / "fixtures" / "pickle"


class EvilReduce:
    """Serialises as a call to os.system. Pickling it does NOT run the command."""

    def __reduce__(self):
        return (os.system, ("echo test",))


def b_unicode(s: str) -> bytes:
    raw = s.encode()
    return b"X" + struct.pack("<I", len(raw)) + raw


def torch_data_pkl() -> bytes:
    """A hand-written PyTorch-style data.pkl: OrderedDict({'weight': _rebuild_tensor_v2(<storage>, ...)})."""
    return b"".join([
        b"\x80\x02",
        b"ccollections\nOrderedDict\nq\x00)Rq\x01(",
        b_unicode("weight"), b"q\x02",
        b"ctorch._utils\n_rebuild_tensor_v2\nq\x03(",
        b"(", b_unicode("storage"), b"ctorch\nFloatStorage\nq\x04", b_unicode("0"), b_unicode("cpu"), b"K\x04tq\x05Q",
        b"K\x00K\x02K\x02\x86K\x02K\x01\x86\x89",
        b"ccollections\nOrderedDict\n)R",
        b"tq\x06Rq\x07u.",
    ])


def torch_zip(data_pkl: bytes, method=zipfile.ZIP_STORED) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=method) as z:
        z.writestr(zipfile.ZipInfo("archive/data.pkl", (2020, 1, 1, 0, 0, 0)), data_pkl, compress_type=method)
        z.writestr(zipfile.ZipInfo("archive/data/0", (2020, 1, 1, 0, 0, 0)), struct.pack("<4f", 1, 2, 3, 4),
                   compress_type=zipfile.ZIP_STORED)
        z.writestr(zipfile.ZipInfo("archive/version", (2020, 1, 1, 0, 0, 0)), b"3\n", compress_type=zipfile.ZIP_STORED)
    return buf.getvalue()


def legacy_torch() -> bytes:
    magic = pickle.dumps(0x1950A86A20F9469CFC6C, protocol=2)
    version = pickle.dumps(1001, protocol=2)
    sys_info = pickle.dumps({"protocol_version": 1001, "little_endian": True}, protocol=2)
    keys = pickle.dumps(["0"], protocol=2)
    return magic + version + sys_info + torch_data_pkl() + keys + struct.pack("<q", 4) + struct.pack("<4f", 1, 2, 3, 4)


def build() -> list[dict]:
    import numpy as np  # only used to *create* benign sample data
    import joblib

    evil = {p: pickle.dumps(EvilReduce(), protocol=p) for p in range(0, 6)}
    od = collections.OrderedDict([("a", 1), ("b", [1.5, "x"])])
    cases = []

    def case(name, filename, data, expect):
        cases.append({"name": name, "file": f"{name}.bin", "filename": filename, "expect": expect, "data": data})

    danger = {"codes": ["PICKLE_DANGEROUS_IMPORT"], "dangerous_any": ["nt.system", "posix.system", "os.system"]}
    for p, data in evil.items():
        case(f"os_system_p{p}", "model.pkl", data, dict(danger, kind="Python pickle"))
    case("eval_proto0_hand", "data.pickle", b"cbuiltins\neval\n(S'1+1'\ntR.",
         {"kind": "Python pickle", "codes": ["PICKLE_DANGEROUS_IMPORT"], "dangerous_any": ["builtins.eval"]})
    case("py2_builtin_alias", "data.pkl", b"c__builtin__\neval\n(S'1'\ntR.",
         {"kind": "Python pickle", "codes": ["PICKLE_DANGEROUS_IMPORT"], "dangerous_any": ["builtins.eval"]})
    # STACK_GLOBAL arguments fetched back from the memo (protocol 4 with MEMOIZE/BINGET).
    case("stack_global_memo", "weights.pkl",
         b"\x80\x04\x8c\x08builtins\x94\x8c\x07getattr\x94\x93\x94h\x00\x8c\x04eval\x94\x93\x94\x86\x94.",
         {"kind": "Python pickle", "codes": ["PICKLE_DANGEROUS_IMPORT"], "dangerous_all": ["builtins.getattr", "builtins.eval"]})
    case("stack_global_hidden", "weights.pkl", b"\x80\x04]\x8c\x06system\x93.",
         {"kind": "Python pickle", "codes": ["PICKLE_DANGEROUS_IMPORT"], "hidden_imports": 1})
    case("dunder_traversal", "x.pkl", b"\x80\x04\x8c\x08builtins\x8c\x15object.__subclasses__\x93.",
         {"kind": "Python pickle", "codes": ["PICKLE_DANGEROUS_IMPORT"]})
    case("unknown_class", "model.pkl", b"\x80\x02cmy_project.models\nNet\nq\x00)\x81q\x01}q\x02b.",
         {"kind": "Python pickle", "codes": ["PICKLE_UNKNOWN_IMPORT"], "absent": ["PICKLE_DANGEROUS_IMPORT", "PICKLE_MALFORMED"],
          "severity": {"PICKLE_UNKNOWN_IMPORT": "medium"}})
    case("library_class", "model.pkl",
         b"\x80\x02csklearn.linear_model._base\nLinearRegression\nq\x00)\x81q\x01}q\x02b.",
         {"kind": "Python pickle", "codes": ["PICKLE_UNKNOWN_IMPORT"], "absent": ["PICKLE_DANGEROUS_IMPORT", "PICKLE_MALFORMED"],
          "severity": {"PICKLE_UNKNOWN_IMPORT": "low"}})
    case("ext_code", "model.pkl", b"\x80\x02\x82\x05)R.",
         {"kind": "Python pickle", "codes": ["PICKLE_UNKNOWN_IMPORT"], "absent": ["PICKLE_DANGEROUS_IMPORT"]})
    for p in (0, 2, 4, 5):
        case(f"ordereddict_p{p}", "state.pkl", pickle.dumps(od, protocol=p),
             {"kind": "Python pickle", "clean": True})
    arr = np.arange(6, dtype=np.float64).reshape(2, 3)
    for p in (2, 3, 5):
        case(f"numpy_array_p{p}", "array.pkl", pickle.dumps(arr, protocol=p), {"kind": "Python pickle", "clean": True})
    case("plain_dict_bin", "cache.bin", pickle.dumps({"k": [1, 2, 3]}, protocol=4), {"kind": "Python pickle", "clean": True})

    buf = io.BytesIO(); np.save(buf, arr); case("npy_numbers", "arr.npy", buf.getvalue(),
                                                {"kind": "NumPy array (.npy)", "codes": ["PICKLE_FILE"], "no_pickle": True})
    obj_arr = np.empty(2, dtype=object); obj_arr[0] = {"a": 1}; obj_arr[1] = "text"
    buf = io.BytesIO(); np.save(buf, obj_arr, allow_pickle=True)
    case("npy_object_benign", "arr.npy", buf.getvalue(), {"kind": "NumPy array holding Python objects (.npy)", "clean": True})
    npy_evil = buf.getvalue()
    hdr = npy_evil[:npy_evil.index(b"\n") + 1]
    case("npy_object_evil", "arr.npy", hdr + evil[3], dict(danger, kind="NumPy array holding Python objects (.npy)"))
    buf = io.BytesIO(); np.savez(buf, a=arr); case("npz_numbers", "arrays.npz", buf.getvalue(),
                                                   {"kind": "NumPy archive (.npz)", "no_pickle": True, "container_verified": True})

    jb = io.BytesIO()
    joblib.dump({"coef": arr, "labels": np.array(["a", "b"], dtype=object), "n": 3}, jb)
    case("joblib_arrays", "model.joblib", jb.getvalue(), {"kind": "joblib file (Python pickle)", "clean": True})
    jb = io.BytesIO()
    joblib.dump({"coef": np.arange(5, dtype=np.int32)}, jb, compress=("zlib", 3))
    case("joblib_zlib", "model.joblib", jb.getvalue(), {"kind": "Compressed pickle (zlib)", "clean": True, "container_verified": True})
    case("gzip_evil_joblib", "model.joblib", gzip.compress(evil[4], mtime=0), dict(danger, kind="Compressed pickle (gzip)"))
    case("zlib_evil_pkl", "model.pkl", zlib.compress(evil[2]), dict(danger, kind="Compressed pickle (zlib)"))
    case("xz_evil_joblib", "model.joblib", lzma.compress(evil[4]),
         {"py": dict(danger, kind="Compressed pickle (xz)"), "js": {"kind": "Compressed pickle", "codes": ["PICKLE_NOT_INSPECTED"]}})
    case("bz2_benign_pkl", "model.pkl", bz2.compress(pickle.dumps(od, protocol=4)),
         {"py": {"kind": "Compressed pickle (bz2)", "clean": True}, "js": {"kind": "Compressed pickle", "codes": ["PICKLE_NOT_INSPECTED"]}})

    case("torch_zip_stored", "model.pt", torch_zip(torch_data_pkl()),
         {"kind": "PyTorch model checkpoint (ZIP)", "clean": True, "container_verified": True})
    case("torch_zip_deflated", "pytorch_model.bin", torch_zip(torch_data_pkl(), zipfile.ZIP_DEFLATED),
         {"kind": "PyTorch model checkpoint (ZIP)", "clean": True, "container_verified": True})
    case("torch_zip_evil", "model.pth", torch_zip(evil[2], zipfile.ZIP_DEFLATED),
         dict(danger, kind="PyTorch model checkpoint (ZIP)", container_verified=True))
    case("torch_legacy", "old.pt", legacy_torch(),
         {"kind": "PyTorch model checkpoint (legacy format)", "clean": True, "container_verified": True})

    case("truncated_evil", "model.pkl", evil[4][:-6],
         {"kind": "Python pickle", "codes": ["PICKLE_DANGEROUS_IMPORT", "PICKLE_MALFORMED"]})
    case("bad_memo", "model.pkl", b"\x80\x02h\x05.", {"kind": "Python pickle", "codes": ["PICKLE_MALFORMED"]})
    case("bad_opcode", "model.pkl", b"\x80\x02N\xff.", {"kind": "Python pickle", "codes": ["PICKLE_MALFORMED"]})
    case("two_streams", "model.pkl", pickle.dumps(od, protocol=4) + evil[4],
         {"kind": "Python pickle", "codes": ["PICKLE_MULTIPLE_STREAMS", "PICKLE_DANGEROUS_IMPORT"]})
    case("trailing_junk", "model.pkl", pickle.dumps(od, protocol=4) + b"\xff\xfe junk",
         {"kind": "Python pickle", "codes": ["PICKLE_TRAILING_DATA"], "absent": ["PICKLE_MALFORMED", "PICKLE_DANGEROUS_IMPORT", "PICKLE_MULTIPLE_STREAMS"]})
    case("not_pickle_png", "photo.png", b"\x89PNG\r\n\x1a\n" + b"\x00" * 32, {"kind": None})
    case("not_pickle_text", "readme.txt", b"hello world\n", {"kind": None})
    case("random_bin", "firmware.bin", bytes(range(1, 64)), {"kind": None})
    return cases


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    cases = build()
    manifest = []
    for c in cases:
        (OUT / c["file"]).write_bytes(c["data"])
        manifest.append({k: c[k] for k in ("name", "file", "filename", "expect")})
    (OUT / "manifest.json").write_text(json.dumps(manifest, indent=1) + "\n", encoding="utf-8")
    print(f"wrote {len(manifest)} fixtures to {OUT}")


if __name__ == "__main__":
    main()
