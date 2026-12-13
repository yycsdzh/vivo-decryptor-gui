#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Tests for timestamp restoration in vivo_engine.py."""

import inspect
import io
import os
import struct
import tempfile
import time

import vivo_engine


def _make_tar_header(name, size, mtime, typeflag=b"0"):
    hdr = bytearray(512)
    name_b = name.encode("utf-8")
    hdr[0 : len(name_b)] = name_b
    hdr[100:108] = b"0000755\x00" if typeflag == b"5" else b"0000644\x00"
    hdr[108:116] = b"0000000\x00"
    hdr[116:124] = b"0000000\x00"
    hdr[124:136] = f"{size:011o}\x00".encode("ascii")
    hdr[136:148] = f"{mtime:011o}\x00".encode("ascii")
    hdr[148:156] = b"        "
    hdr[156:157] = typeflag
    hdr[257:263] = b"ustar\x00"
    hdr[263:265] = b"00"
    chk = sum(hdr)
    hdr[148:156] = f"{chk:06o}\x00 ".encode("ascii")
    return bytes(hdr)


def build_synthetic_tar_ab():
    """Build a synthetic Android Backup (.ab) ustar tar stream with known mtimes."""
    buf = bytearray(vivo_engine.AB_HEADER)
    entries = [
        ("parent/", b"", 1600000000, b"5"),
        ("parent/nested/", b"", 1650000000, b"5"),
        ("parent/nested/file1.txt", b"hello tar 1", 1600000000, b"0"),
        ("parent/file2.txt", b"hello tar 2", 1700000000, b"0"),
        ("parent/zero_time.txt", b"zero mtime", 0, b"0"),
    ]
    for name, data, mtime, typeflag in entries:
        buf.extend(_make_tar_header(name, len(data), mtime, typeflag=typeflag))
        if data:
            buf.extend(data)
            pad = (512 - len(data) % 512) % 512
            buf.extend(b"\x00" * pad)
    buf.extend(b"\x00" * 1024)
    return bytes(buf)


def _epoch_to_dos(epoch):
    if not epoch:
        return 0, 0
    lt = time.localtime(epoch)
    dos_time = ((lt.tm_hour & 0x1F) << 11) | ((lt.tm_min & 0x3F) << 5) | ((lt.tm_sec // 2) & 0x1F)
    dos_date = (((lt.tm_year - 1980) & 0x7F) << 9) | ((lt.tm_mon & 0x0F) << 5) | (lt.tm_mday & 0x1F)
    return dos_time, dos_date


def _make_zip_local_entry(name, data, mtime):
    name_b = name.encode("utf-8")
    dos_time, dos_date = _epoch_to_dos(mtime)
    hdr = struct.pack(
        "<4sHHHHHIIIHH",
        vivo_engine.ZIP_LOCAL_SIG,
        20,           # version needed
        0,            # flags
        0,            # compression (stored)
        dos_time,
        dos_date,
        0,            # crc32 (unused by stream parser)
        len(data),    # compressed size
        len(data),    # uncompressed size
        len(name_b),  # filename len
        0,            # extra len
    )
    return hdr + name_b + data


def build_synthetic_stream_zip():
    """Build a synthetic stream-ZIP (local headers only) with known mtimes."""
    buf = bytearray()
    entries = [
        ("parent/", b"", 1600000000),
        ("parent/nested/", b"", 1650000000),
        ("parent/nested/file1.txt", b"hello zip 1", 1600000000),
        ("parent/file2.txt", b"hello zip 2", 1700000000),
        ("parent/zero_time.txt", b"zero mtime", 0),
    ]
    for name, data, mtime in entries:
        buf.extend(_make_zip_local_entry(name, data, mtime))
    return bytes(buf)


def assert_mtime_close(path, expected, tol=2.0):
    actual = os.path.getmtime(path)
    diff = abs(actual - expected)
    assert diff <= tol, f"{path}: expected mtime ~{expected}, got {actual} (diff={diff:.2f}s)"


def assert_mtime_now(path, now, tol=15.0):
    actual = os.path.getmtime(path)
    diff = abs(actual - now)
    assert diff <= tol, f"{path}: expected mtime near now ({now:.1f}), got {actual:.1f} (diff={diff:.2f}s)"


def main():
    # Verify all public extraction entry points accept restore_times=True
    for fn in (
        vivo_engine.extract_tar_stream,
        vivo_engine.extract_selected,
        vivo_engine.parse_stream_zip,
        vivo_engine.decrypt_backup,
    ):
        sig = inspect.signature(fn)
        assert "restore_times" in sig.parameters, f"{fn.__name__} missing restore_times parameter"
        assert sig.parameters["restore_times"].default is True, (
            f"{fn.__name__}.restore_times default must be True"
        )

    tar_bytes = build_synthetic_tar_ab()
    zip_bytes = build_synthetic_stream_zip()

    with tempfile.TemporaryDirectory(prefix="vivo_test_times_") as tmp:
        tar_path = os.path.join(tmp, "sample.ab")
        zip_path = os.path.join(tmp, "sample.zip")
        with open(tar_path, "wb") as f:
            f.write(tar_bytes)
        with open(zip_path, "wb") as f:
            f.write(zip_bytes)

        # 1. Tar stream with restore_times=True
        out_tar_on = os.path.join(tmp, "tar_on")
        now = time.time()
        n, _ = vivo_engine.extract_tar_stream(io.BytesIO(tar_bytes).read, out_tar_on, restore_times=True)
        assert n == 3, f"expected 3 tar files, got {n}"
        assert_mtime_close(os.path.join(out_tar_on, "parent", "nested", "file1.txt"), 1600000000)
        assert_mtime_close(os.path.join(out_tar_on, "parent", "file2.txt"), 1700000000)
        assert_mtime_now(os.path.join(out_tar_on, "parent", "zero_time.txt"), now)
        assert_mtime_close(os.path.join(out_tar_on, "parent", "nested"), 1650000000)
        assert_mtime_close(os.path.join(out_tar_on, "parent"), 1600000000)

        # 2. Tar stream with restore_times=False
        out_tar_off = os.path.join(tmp, "tar_off")
        now = time.time()
        n, _ = vivo_engine.extract_tar_stream(io.BytesIO(tar_bytes).read, out_tar_off, restore_times=False)
        assert n == 3, f"expected 3 tar files, got {n}"
        assert_mtime_now(os.path.join(out_tar_off, "parent", "nested", "file1.txt"), now)
        assert_mtime_now(os.path.join(out_tar_off, "parent", "file2.txt"), now)
        assert_mtime_now(os.path.join(out_tar_off, "parent", "nested"), now)
        assert_mtime_now(os.path.join(out_tar_off, "parent"), now)

        # 3. Tar extract_selected with restore_times=True
        out_tar_sel = os.path.join(tmp, "tar_sel")
        n, _ = vivo_engine.extract_selected(
            tar_path, ["parent/nested/file1.txt"], out_tar_sel, restore_times=True
        )
        assert n == 1, f"expected 1 selected tar file, got {n}"
        assert_mtime_close(os.path.join(out_tar_sel, "parent", "nested", "file1.txt"), 1600000000)
        assert_mtime_close(os.path.join(out_tar_sel, "parent", "nested"), 1650000000)
        assert_mtime_close(os.path.join(out_tar_sel, "parent"), 1600000000)

        # 4. Stream-ZIP parse_stream_zip with restore_times=True
        out_zip_on = os.path.join(tmp, "zip_on")
        now = time.time()
        n, _ = vivo_engine.parse_stream_zip(zip_path, out_zip_on, restore_times=True)
        assert n == 3, f"expected 3 zip files, got {n}"
        assert_mtime_close(os.path.join(out_zip_on, "parent", "nested", "file1.txt"), 1600000000)
        assert_mtime_close(os.path.join(out_zip_on, "parent", "file2.txt"), 1700000000)
        assert_mtime_now(os.path.join(out_zip_on, "parent", "zero_time.txt"), now)
        assert_mtime_close(os.path.join(out_zip_on, "parent", "nested"), 1650000000)
        assert_mtime_close(os.path.join(out_zip_on, "parent"), 1600000000)

        # 5. Stream-ZIP parse_stream_zip with restore_times=False
        out_zip_off = os.path.join(tmp, "zip_off")
        now = time.time()
        n, _ = vivo_engine.parse_stream_zip(zip_path, out_zip_off, restore_times=False)
        assert n == 3, f"expected 3 zip files, got {n}"
        assert_mtime_now(os.path.join(out_zip_off, "parent", "nested", "file1.txt"), now)
        assert_mtime_now(os.path.join(out_zip_off, "parent", "file2.txt"), now)
        assert_mtime_now(os.path.join(out_zip_off, "parent", "nested"), now)
        assert_mtime_now(os.path.join(out_zip_off, "parent"), now)

        # 6. Stream-ZIP extract_selected with restore_times=True & False
        out_zip_sel = os.path.join(tmp, "zip_sel")
        n, _ = vivo_engine.extract_selected(
            zip_path, ["parent/nested/file1.txt"], out_zip_sel, restore_times=True
        )
        assert n == 1, f"expected 1 selected zip file, got {n}"
        assert_mtime_close(os.path.join(out_zip_sel, "parent", "nested", "file1.txt"), 1600000000)
        assert_mtime_close(os.path.join(out_zip_sel, "parent", "nested"), 1650000000)
        assert_mtime_close(os.path.join(out_zip_sel, "parent"), 1600000000)

        out_zip_sel_off = os.path.join(tmp, "zip_sel_off")
        now = time.time()
        n, _ = vivo_engine.extract_selected(
            zip_path, ["parent/nested/file1.txt"], out_zip_sel_off, restore_times=False
        )
        assert n == 1
        assert_mtime_now(os.path.join(out_zip_sel_off, "parent", "nested", "file1.txt"), now)

        # 7. list_zip_entries exposes mtime on both tar and zip
        tar_list = vivo_engine.list_zip_entries(tar_path)
        zip_list = vivo_engine.list_zip_entries(zip_path)
        assert len(tar_list) == 3 and len(zip_list) == 3
        assert tar_list[0]["mtime"] == 1600000000
        assert abs(zip_list[0]["mtime"] - 1600000000) <= 2.0
        assert tar_list[2]["mtime"] is None
        assert zip_list[2]["mtime"] is None

    print("ENGINE_TIME_OK")


if __name__ == "__main__":
    main()
