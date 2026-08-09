#!/usr/bin/env python3
"""Run externally supplied AES-128-GCM vectors against microcrypt.

The corpora deliberately remain outside the repository.  This runner accepts an
official NIST GCMVS zip and a checked-out/downloaded Wycheproof JSON file.
Only the public AES-128, 96-bit IV, 128-bit tag API profile is selected.
"""
import argparse
import ctypes
import json
import sys
import zipfile


class Aes128(ctypes.Structure):
    _fields_ = [("magic", ctypes.c_uint32), ("state", ctypes.c_uint32),
                ("round_keys", ctypes.c_uint32 * 44)]


OK = 0
AUTH_FAILED = 6


def hexbytes(value):
    return bytes.fromhex(value) if value else b""


def ptr(data):
    return ctypes.c_char_p(data) if data else None


def load_library(path):
    lib = ctypes.CDLL(path)
    lib.mcrypt_aes128_init.argtypes = [ctypes.POINTER(Aes128), ctypes.c_void_p]
    lib.mcrypt_aes128_init.restype = ctypes.c_int
    lib.mcrypt_aes128_gcm_encrypt.argtypes = [ctypes.POINTER(Aes128), ctypes.c_void_p,
        ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t,
        ctypes.c_void_p, ctypes.c_void_p]
    lib.mcrypt_aes128_gcm_encrypt.restype = ctypes.c_int
    lib.mcrypt_aes128_gcm_decrypt.argtypes = [ctypes.POINTER(Aes128), ctypes.c_void_p,
        ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t,
        ctypes.c_void_p, ctypes.c_void_p]
    lib.mcrypt_aes128_gcm_decrypt.restype = ctypes.c_int
    return lib


def crypt(lib, decrypt, key, iv, aad, text, tag=None):
    ctx = Aes128()
    key_buf = ctypes.create_string_buffer(key)
    iv_buf = ctypes.create_string_buffer(iv)
    aad_buf = ctypes.create_string_buffer(aad) if aad else None
    text_buf = ctypes.create_string_buffer(text) if text else None
    out_buf = ctypes.create_string_buffer(len(text)) if text else None
    tag_buf = ctypes.create_string_buffer(tag, 16) if tag is not None else ctypes.create_string_buffer(16)
    if lib.mcrypt_aes128_init(ctypes.byref(ctx), key_buf) != OK:
        raise RuntimeError("AES initialization failed")
    fn = lib.mcrypt_aes128_gcm_decrypt if decrypt else lib.mcrypt_aes128_gcm_encrypt
    if decrypt:
        status = fn(ctypes.byref(ctx), iv_buf, aad_buf, len(aad), text_buf, len(text), tag_buf, out_buf)
    else:
        status = fn(ctypes.byref(ctx), iv_buf, aad_buf, len(aad), text_buf, len(text), out_buf, tag_buf)
    return status, (out_buf.raw if out_buf else b""), tag_buf.raw


def rsp_records(text):
    params, record = {}, {}
    for raw in text.splitlines():
        line = raw.rstrip("\r\n")
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if line.strip().startswith("[") and line.strip().endswith("]"):
            line = line.strip()
            # A section boundary terminates the last Count record.  Yielding it
            # here prevents the following section's lengths being assigned to it.
            if record:
                yield params, record
                record = {}
                params = {}
            params.update({part.split(" = ", 1)[0]: part.split(" = ", 1)[1]
                           for part in line[1:-1].split(", ") if " = " in part})
            continue
        if line == "FAIL":
            record["FAIL"] = "1"
            continue
        if " = " in line:
            key, value = line.split(" = ", 1)
            if key == "Count" and record:
                yield params, record
                record = {}
            record[key] = value
    if record:
        yield params, record


def nist_kind(filename, params, case):
    """Return (kind, reason), where kind is selected or skip classification."""
    if filename.rsplit("/", 1)[-1].lower() not in ("gcmencryptextiv128.rsp", "gcmdecrypt128.rsp"):
        return "skip-unsupported", "response file is not a known-answer response file"
    if params.get("Keylen") != "128" or params.get("IVlen") != "96" or params.get("Taglen") != "128":
        return "skip-unsupported", "key, IV, or tag size is outside the API profile"
    decrypt = "decrypt" in filename.lower()
    required = ("Key", "IV", "AAD", "Tag", "CT") if decrypt else ("Key", "IV", "AAD", "PT", "CT", "Tag")
    if decrypt and "FAIL" not in case:
        required += ("PT",)
    if any(field not in case for field in required):
        return "skip-incomplete", "record lacks an independently expected field"
    if decrypt:
        return ("decrypt-invalid", "") if "FAIL" in case else ("decrypt-valid", "")
    return "encrypt", ""


def parser_selftest():
    valid_encrypt = """[Keylen = 128]\n[IVlen = 96]\n[Taglen = 128]\nCount = 1\nKey = 00\nIV = 00\nAAD = \nPT = \nCT = \nTag = 00\n"""
    valid_decrypt = """[Keylen = 128]\n[IVlen = 96]\n[Taglen = 128]\nCount = 1\nKey = 00\nIV = 00\nAAD = \nCT = \nTag = 00\nPT = \n"""
    decrypt_fail = valid_decrypt.replace("Tag = 00", "Tag = 00\nFAIL")
    records = list(rsp_records(valid_encrypt))
    assert nist_kind("gcmEncryptExtIV128.rsp", *records[0])[0] == "encrypt", nist_kind("gcmEncryptExtIV128.rsp", *records[0])
    records = list(rsp_records(valid_decrypt))
    assert nist_kind("gcmDecrypt128.rsp", *records[0])[0] == "decrypt-valid"
    records = list(rsp_records(decrypt_fail))
    assert nist_kind("gcmDecrypt128.rsp", *records[0])[0] == "decrypt-invalid"
    for missing in ("PT", "CT", "Tag"):
        params, case = list(rsp_records(valid_encrypt))[0]
        case.pop(missing)
        assert nist_kind("gcmEncryptExtIV128.rsp", params, case)[0] == "skip-incomplete"
    for field, value in (("IVlen", "64"), ("Taglen", "96"), ("Keylen", "256")):
        text = valid_encrypt.replace(field + " = " + ("96" if field == "IVlen" else "128"), field + " = " + value)
        assert nist_kind("gcmEncryptExtIV128.rsp", *list(rsp_records(text))[0])[0] == "skip-unsupported"
    assert nist_kind("gcmEncrypt128MCT.rsp", *list(rsp_records(valid_encrypt))[0])[0] == "skip-unsupported"
    print("PARSER_SELFTEST: PASS")


def nist(lib, archive):
    result = {"encrypt_selected": 0, "encrypt_passed": 0, "decrypt_valid_selected": 0,
              "decrypt_valid_passed": 0, "decrypt_invalid_selected": 0,
              "decrypt_invalid_rejected": 0, "unexpected_accepts": 0,
              "crypto_failures": 0, "parser_errors": 0, "skipped_unsupported": 0,
              "skipped_incomplete": 0}
    with zipfile.ZipFile(archive) as vectors:
        for name in vectors.namelist():
            # The archive also contains MCT and generation-request formats.  These
            # lack an independently expected output and are not API test vectors.
            if not name.lower().endswith(".rsp"):
                continue
            for params, case in rsp_records(vectors.read(name).decode("ascii")):
                kind, reason = nist_kind(name, params, case)
                if kind == "skip-unsupported":
                    result["skipped_unsupported"] += 1
                    continue
                if kind == "skip-incomplete":
                    result["skipped_incomplete"] += 1
                    continue
                try:
                    decrypt_file = kind != "encrypt"
                    key, iv = hexbytes(case["Key"]), hexbytes(case["IV"])
                    aad = hexbytes(case.get("AAD", ""))
                    text = hexbytes(case["CT"] if decrypt_file else case["PT"])
                    tag = hexbytes(case["Tag"])
                    status, output, actual_tag = crypt(lib, decrypt_file, key, iv, aad, text, tag if decrypt_file else None)
                    label = "%s Count=%s" % (name, case.get("Count", "?"))
                    if kind == "decrypt-invalid":
                        result["decrypt_invalid_selected"] += 1
                        if status != AUTH_FAILED:
                            result["unexpected_accepts"] += 1
                            raise ValueError("%s expected auth failure, got %d" % (label, status))
                        result["decrypt_invalid_rejected"] += 1
                    elif kind == "decrypt-valid":
                        result["decrypt_valid_selected"] += 1
                        if status != OK or output != hexbytes(case["PT"]):
                            raise ValueError("%s expected plaintext/auth success, got status %d" % (label, status))
                        result["decrypt_valid_passed"] += 1
                    else:
                        result["encrypt_selected"] += 1
                        if status != OK or output != hexbytes(case["CT"]) or actual_tag != tag:
                            raise ValueError("%s expected ciphertext/tag, got status %d" % (label, status))
                        result["encrypt_passed"] += 1
                except ValueError as error:
                    result["crypto_failures"] += 1
                    print("NIST failure: %s" % error, file=sys.stderr)
    return result


def wycheproof(lib, path):
    result = {"selected": 0, "valid": 0, "invalid": 0, "acceptable": 0, "failed": 0, "skipped": 0}
    data = json.load(open(path, encoding="utf-8"))
    for group in data["testGroups"]:
        for case in group["tests"]:
            key, iv, tag = hexbytes(case["key"]), hexbytes(case["iv"]), hexbytes(case["tag"])
            if len(key) != 16 or len(iv) != 12 or len(tag) != 16:
                result["skipped"] += 1
                continue
            verdict = case["result"]
            if verdict == "acceptable":
                result["acceptable"] += 1
                continue
            result["selected"] += 1
            try:
                status, output, _ = crypt(lib, True, key, iv, hexbytes(case["aad"]), hexbytes(case["ct"]), tag)
                if verdict == "valid":
                    result["valid"] += 1
                    if status != OK or output != hexbytes(case["msg"]):
                        raise ValueError("tcId %s expected valid, got status %d" % (case["tcId"], status))
                elif verdict == "invalid":
                    result["invalid"] += 1
                    if status != AUTH_FAILED:
                        raise ValueError("tcId %s expected invalid, got status %d" % (case["tcId"], status))
                else:
                    raise ValueError("tcId %s has unknown result %s" % (case["tcId"], verdict))
            except ValueError as error:
                result["failed"] += 1
                print("Wycheproof failure: %s" % error, file=sys.stderr)
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--library")
    parser.add_argument("--nist")
    parser.add_argument("--wycheproof")
    parser.add_argument("--parser-selftest", action="store_true")
    args = parser.parse_args()
    if args.parser_selftest:
        parser_selftest()
    if not args.nist and not args.wycheproof:
        return 0
    if not args.library:
        parser.error("--library is required with an external corpus")
    lib = load_library(args.library)
    failed = 0
    if args.nist:
        report = nist(lib, args.nist)
        failed += report["crypto_failures"] + report["parser_errors"]
        print("NIST " + " ".join("%s=%s" % item for item in sorted(report.items())))
    if args.wycheproof:
        report = wycheproof(lib, args.wycheproof)
        failed += report["failed"]
        print("WYCHEPROOF selected={selected} valid_passed={valid} invalid_rejected={invalid} acceptable={acceptable} failed={failed} skipped={skipped}".format(**report))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
