# -*- coding: utf-8 -*-
"""Deterministic large-raw-file slicer, JSON Schema Key Census, and lossless parity verifier (`ntw raw-slice`).

Prevents LLM silent truncation / partial field grabbing on large raw artifacts (>64 KB):
  1. Refuses full inline reads above `max_inline_bytes` (default 65,536 B) unless a bounded
     byte slice (`<= max_slice_bytes`, default 4,096 B) or an explicit derived-bundle allowlist
     is specified; always emits exact `source_sha256`, `source_bytes`, `returned_bytes`,
     `truncated`, and `missing_chars` computed deterministically from raw bytes.
  2. Runs a recursive JSON Schema Key Census (including duplicate-key detection and automatic
     `text` vs `raw_text` / `raw_text.text` divergence alerts across differing root wrappers).
  3. Verifies exact byte-for-byte parity between an original file and a copy/transcript,
     catching equal-length single-character substitutions and tail truncations.
"""
import hashlib
import json
import os
import sys

DEFAULT_MAX_INLINE_BYTES = 65536
DEFAULT_MAX_SLICE_BYTES = 4096


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def _is_allowlisted(path, allowlist_paths):
    if not allowlist_paths:
        return False
    norm = os.path.normcase(os.path.abspath(path))
    base = os.path.basename(norm)
    for item in allowlist_paths:
        s = str(item or "").strip()
        if not s:
            continue
        if os.path.normcase(os.path.abspath(s)) == norm or os.path.normcase(os.path.basename(s)) == base:
            return True
    return False


def slice_raw_file(
    path,
    start_byte=0,
    end_byte=None,
    max_inline_bytes=DEFAULT_MAX_INLINE_BYTES,
    max_slice_bytes=DEFAULT_MAX_SLICE_BYTES,
    allow_derived=False,
    allowlist_paths=(),
):
    abs_path = os.path.abspath(os.path.expanduser(path))
    if not os.path.isfile(abs_path):
        return {"ok": False, "code": "FILE_NOT_FOUND", "path": abs_path, "error": f"File not found: {abs_path}"}

    with open(abs_path, "rb") as f:
        raw = f.read()

    source_bytes = len(raw)
    source_sha = sha256_bytes(raw)
    source_text = raw.decode("utf-8", errors="replace")
    source_chars = len(source_text)

    explicit_slice = (start_byte not in (None, 0)) or (end_byte is not None)
    start = int(start_byte or 0)
    end = source_bytes if end_byte is None else int(end_byte)

    if start < 0 or end < start or end > source_bytes:
        return {
            "ok": False,
            "code": "INVALID_SLICE_RANGE",
            "path": abs_path,
            "source_sha256": source_sha,
            "source_bytes": source_bytes,
            "slice_start_byte": start,
            "slice_end_byte": end,
            "missing_chars": source_chars,
            "error": f"Invalid byte range [{start}, {end}] for size {source_bytes}",
        }

    exempt = bool(allow_derived) or _is_allowlisted(abs_path, allowlist_paths)
    if not explicit_slice:
        if source_bytes > int(max_inline_bytes) and not exempt:
            return {
                "ok": False,
                "code": "RAW_OVER_64KB_REFUSED",
                "path": abs_path,
                "source_sha256": source_sha,
                "source_bytes": source_bytes,
                "max_inline_bytes": int(max_inline_bytes),
                "slice_start_byte": 0,
                "slice_end_byte": 0,
                "returned_bytes": 0,
                "truncated": True,
                "missing_chars": source_chars,
                "error": (
                    f"Raw file ({source_bytes} B) exceeds inline limit ({max_inline_bytes} B); "
                    f"pass --start/--end (<= {max_slice_bytes} B), --schema-census, or --verify-parity."
                ),
            }
        chunk = raw
        chunk_text = source_text
        return {
            "ok": True,
            "code": "DERIVED_ALLOWLISTED" if (source_bytes > int(max_inline_bytes) and exempt) else "INLINE_OK",
            "path": abs_path,
            "source_sha256": source_sha,
            "slice_sha256": source_sha,
            "source_bytes": source_bytes,
            "slice_start_byte": 0,
            "slice_end_byte": source_bytes,
            "returned_bytes": source_bytes,
            "returned_chars": source_chars,
            "truncated": False,
            "missing_chars": 0,
            "slice_text": chunk_text,
        }

    req_len = end - start
    if req_len > int(max_slice_bytes):
        return {
            "ok": False,
            "code": "SLICE_OVER_LIMIT",
            "path": abs_path,
            "source_sha256": source_sha,
            "source_bytes": source_bytes,
            "slice_start_byte": start,
            "slice_end_byte": end,
            "max_slice_bytes": int(max_slice_bytes),
            "returned_bytes": 0,
            "truncated": True,
            "missing_chars": source_chars,
            "error": f"Requested slice ({req_len} B) exceeds max_slice_bytes ({max_slice_bytes} B).",
        }

    chunk = raw[start:end]
    chunk_text = chunk.decode("utf-8", errors="replace")
    returned_chars = len(chunk_text)
    truncated = (start > 0) or (end < source_bytes)
    missing_chars = 0 if not truncated else max(0, source_chars - returned_chars)
    return {
        "ok": True,
        "code": "SLICE_OK",
        "path": abs_path,
        "source_sha256": source_sha,
        "slice_sha256": sha256_bytes(chunk),
        "source_bytes": source_bytes,
        "slice_start_byte": start,
        "slice_end_byte": end,
        "returned_bytes": len(chunk),
        "returned_chars": returned_chars,
        "truncated": truncated,
        "missing_chars": missing_chars,
        "slice_text": chunk_text,
    }


def _json_type_name(val):
    if val is None:
        return "null"
    if isinstance(val, bool):
        return "bool"
    if isinstance(val, int):
        return "int"
    if isinstance(val, float):
        return "float"
    if isinstance(val, str):
        return "str"
    if isinstance(val, list):
        return "list"
    if isinstance(val, dict):
        return "object"
    return type(val).__name__


def json_schema_key_census(path, max_nodes=250000):
    """Recursively enumerate every JSON key path, detect duplicate keys, and flag text vs raw_text diffs."""
    abs_path = os.path.abspath(os.path.expanduser(path))
    if not os.path.isfile(abs_path):
        return {"ok": False, "code": "FILE_NOT_FOUND", "path": abs_path, "error": f"File not found: {abs_path}"}

    with open(abs_path, "rb") as f:
        raw = f.read()
    source_sha = sha256_bytes(raw)
    source_bytes = len(raw)

    dup_keys = []

    def _pairs_hook(pairs):
        obj = {}
        seen = set()
        for k, v in pairs:
            if k in seen:
                dup_keys.append(k)
            seen.add(k)
            obj[k] = v
        return obj

    try:
        parsed = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs_hook)
    except Exception as exc:
        return {
            "ok": False,
            "code": "INVALID_JSON",
            "path": abs_path,
            "source_sha256": source_sha,
            "source_bytes": source_bytes,
            "error": str(exc),
        }

    stats = {}
    text_diffs = []
    visited = 0
    capped = False

    def _record(jpath, val):
        ent = stats.setdefault(jpath, {"count": 0, "types": set(), "min_str_len": None, "max_str_len": None})
        ent["count"] += 1
        ent["types"].add(_json_type_name(val))
        if isinstance(val, str):
            ln = len(val)
            ent["min_str_len"] = ln if ent["min_str_len"] is None else min(ent["min_str_len"], ln)
            ent["max_str_len"] = ln if ent["max_str_len"] is None else max(ent["max_str_len"], ln)

    def _walk(node, prefix):
        nonlocal visited, capped
        if visited >= max_nodes:
            capped = True
            return
        visited += 1
        if isinstance(node, dict):
            # Detect text vs raw_text / raw_text.text divergence on the same object
            if "text" in node and "raw_text" in node:
                t_val = node.get("text")
                rt_obj = node.get("raw_text")
                rt_val = rt_obj.get("text") if isinstance(rt_obj, dict) else (rt_obj if isinstance(rt_obj, str) else None)
                if isinstance(t_val, str) and isinstance(rt_val, str) and t_val != rt_val:
                    text_diffs.append({
                        "path": prefix or "/",
                        "text_chars": len(t_val),
                        "raw_text_chars": len(rt_val),
                        "delta_chars": len(rt_val) - len(t_val),
                    })
            for k, v in node.items():
                child = f"{prefix}/{k}"
                _record(child, v)
                _walk(v, child)
        elif isinstance(node, list):
            for item in node:
                if visited >= max_nodes:
                    capped = True
                    return
                child = f"{prefix}[]"
                _record(child, item)
                _walk(item, child)

    _walk(parsed, "")
    paths_out = {}
    for k in sorted(stats):
        ent = stats[k]
        row = {"count": ent["count"], "types": sorted(ent["types"])}
        if ent["min_str_len"] is not None:
            row["min_str_len"] = ent["min_str_len"]
            row["max_str_len"] = ent["max_str_len"]
        paths_out[k] = row

    root_keys = sorted(parsed.keys()) if isinstance(parsed, dict) else []
    return {
        "ok": True,
        "code": "SCHEMA_CENSUS_OK",
        "path": abs_path,
        "source_sha256": source_sha,
        "source_bytes": source_bytes,
        "root_type": _json_type_name(parsed),
        "root_keys": root_keys,
        "path_count": len(paths_out),
        "duplicate_keys": sorted(set(dup_keys)),
        "text_vs_raw_text_diffs": text_diffs,
        "node_limit_hit": capped,
        "paths": paths_out,
    }


def verify_parity(source_path, copy_path=None, expected_sha256=None):
    """Verify exact byte-for-byte parity between source and copy (or expected SHA-256)."""
    src_abs = os.path.abspath(os.path.expanduser(source_path))
    if not os.path.isfile(src_abs):
        return {"ok": False, "code": "SOURCE_NOT_FOUND", "path": src_abs}

    with open(src_abs, "rb") as f:
        src_raw = f.read()
    src_sha = sha256_bytes(src_raw)
    src_len = len(src_raw)

    if expected_sha256 is not None and copy_path is None:
        exp = str(expected_sha256).strip().lower()
        ok = (src_sha == exp)
        return {
            "ok": ok,
            "code": "PARITY_OK" if ok else "SHA256_MISMATCH",
            "source_path": src_abs,
            "source_sha256": src_sha,
            "expected_sha256": exp,
            "source_bytes": src_len,
        }

    cpy_abs = os.path.abspath(os.path.expanduser(copy_path or ""))
    if not os.path.isfile(cpy_abs):
        return {
            "ok": False,
            "code": "COPY_NOT_FOUND",
            "source_path": src_abs,
            "copy_path": cpy_abs,
            "source_sha256": src_sha,
            "source_bytes": src_len,
        }

    with open(cpy_abs, "rb") as f:
        cpy_raw = f.read()
    cpy_sha = sha256_bytes(cpy_raw)
    cpy_len = len(cpy_raw)

    first_diff = None
    if src_raw != cpy_raw:
        limit = min(src_len, cpy_len)
        for idx in range(limit):
            if src_raw[idx] != cpy_raw[idx]:
                first_diff = idx
                break
        if first_diff is None:
            first_diff = limit

    ok = (src_sha == cpy_sha and src_len == cpy_len)
    if ok:
        code = "PARITY_OK"
    elif src_len != cpy_len:
        code = "LENGTH_MISMATCH"
    else:
        code = "BYTE_CONTENT_MISMATCH"

    return {
        "ok": ok,
        "code": code,
        "source_path": src_abs,
        "copy_path": cpy_abs,
        "source_sha256": src_sha,
        "copy_sha256": cpy_sha,
        "source_bytes": src_len,
        "copy_bytes": cpy_len,
        "delta_bytes": cpy_len - src_len,
        "first_diff_offset": first_diff,
    }


def run(
    path,
    start_byte=0,
    end_byte=None,
    max_inline_bytes=DEFAULT_MAX_INLINE_BYTES,
    max_slice_bytes=DEFAULT_MAX_SLICE_BYTES,
    allow_derived=False,
    allowlist_paths=(),
    schema_census=False,
    verify_copy=None,
    expected_sha256=None,
    as_json=True,
):
    if schema_census:
        res = json_schema_key_census(path)
    elif verify_copy or expected_sha256:
        res = verify_parity(path, copy_path=verify_copy, expected_sha256=expected_sha256)
    else:
        res = slice_raw_file(
            path,
            start_byte=start_byte,
            end_byte=end_byte,
            max_inline_bytes=max_inline_bytes,
            max_slice_bytes=max_slice_bytes,
            allow_derived=allow_derived,
            allowlist_paths=allowlist_paths,
        )
    if as_json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        status = "PASS" if res.get("ok") else "FAIL"
        print(f"[{status}] {res.get('code')} bytes={res.get('source_bytes')} sha256={res.get('source_sha256', '')[:16]}")
        if res.get("error"):
            print(res["error"], file=sys.stderr)
    return 0 if res.get("ok") else 1
