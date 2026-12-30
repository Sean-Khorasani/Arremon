#!/usr/bin/env python3
"""Generate a PEM/DER CSR using a Arremon PKCS#11 provider key.

Calls the running Arremon admin socket:
  crypto public-key pkcs11 <uri>
  crypto sign-hex pkcs11 <uri> <ECDSA-RAW|ML-DSA-xx> <hex-data>
so the private key never leaves the SoftHSM token. Supports EC P-256/P-384 and
ML-DSA-44/65/87 keys and emits Subject CN, SAN (DNS + IPv4) and signature
algorithm identifiers accepted by OpenSSL 4.x and Pebble/Go 1.27.
"""
import argparse
import base64
import hashlib
import socket
import sys

OID_ECDSA_SHA256 = bytes.fromhex("06082a8648ce3d040302")
OID_ECDSA_SHA384 = bytes.fromhex("06082a8648ce3d040303")
OID_MLDSA = {
    "ML-DSA-44": bytes.fromhex("0609608648016503040311"),
    "ML-DSA-65": bytes.fromhex("0609608648016503040312"),
    "ML-DSA-87": bytes.fromhex("0609608648016503040313"),
}
OID_CN = bytes.fromhex("0603550403")
OID_SAN = bytes.fromhex("0603551d11")
OID_EXT_REQ = bytes.fromhex("06092a864886f70d01090e")
VERSION_ZERO = bytes.fromhex("020100")


def der_len(n):
    if n < 0x80:
        return bytes([n])
    if n <= 0xFF:
        return bytes([0x81, n])
    if n <= 0xFFFF:
        return bytes([0x82, n >> 8, n & 0xFF])
    return bytes([0x83, n >> 16, (n >> 8) & 0xFF, n & 0xFF])


def tlv(tag, *parts):
    body = b"".join(parts)
    return bytes([tag]) + der_len(len(body)) + body


def der_int_unsigned(raw):
    if raw and raw[0] & 0x80:
        raw = b"\x00" + raw
    return tlv(0x02, raw)


def admin_command(sock_path, line):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(30)
    s.connect(sock_path)
    s.sendall(line.encode() + b"\n")
    try:
        s.shutdown(socket.SHUT_WR)
    except OSError:
        pass
    out = b""
    while True:
        try:
            b = s.recv(65536)
        except socket.timeout:
            break
        if not b:
            break
        out += b
    s.close()
    return out.decode(errors="replace").strip()


def admin_ok(sock, line):
    out = admin_command(sock, line)
    if not out.startswith("OK "):
        raise RuntimeError(f"admin command failed: {line[:80]} -> {out[:200]}")
    return out[3:].strip()


def ecdsa_raw_to_der(raw):
    if len(raw) % 2:
        raise ValueError("odd ECDSA raw signature length")
    half = len(raw) // 2
    return tlv(0x30, der_int_unsigned(raw[:half]), der_int_unsigned(raw[half:]))


def build_csr(sock, uri, alg, cn, sans_dns, sans_ip):
    spki = bytes.fromhex(admin_ok(sock, f"crypto public-key pkcs11 {uri}"))
    # Subject Name: CN
    cn_utf8 = tlv(0x0C, cn.encode())
    atv = tlv(0x30, OID_CN, cn_utf8)
    rdn = tlv(0x31, atv)
    subject = tlv(0x30, rdn)
    # SubjectAltName extension
    gens = []
    for d in sans_dns:
        gens.append(tlv(0x82, d.encode()))
    for ip in sans_ip:
        parts = [int(x) for x in ip.split(".")]
        if len(parts) != 4 or any(p < 0 or p > 255 for p in parts):
            raise ValueError("only IPv4 SANs are supported")
        gens.append(tlv(0x87, bytes(parts)))
    san_value = tlv(0x30, *gens)
    extension = tlv(0x30, OID_SAN, tlv(0x04, san_value))
    extensions = tlv(0x30, extension)
    attr = tlv(0x30, OID_EXT_REQ, tlv(0x31, extensions))
    attrs = tlv(0xA0, attr)
    tbs = tlv(0x30, VERSION_ZERO, subject, spki, attrs)
    if alg.startswith("ML-DSA"):
        if alg not in OID_MLDSA:
            raise ValueError(f"unsupported ML-DSA algorithm {alg}")
        sig_alg = OID_MLDSA[alg]
        sig = bytes.fromhex(admin_ok(sock, f"crypto sign-hex pkcs11 {uri} {alg} {tbs.hex()}"))
    elif alg in ("EC-P256", "ES256", "P-256"):
        digest = hashlib.sha256(tbs).digest()
        raw = bytes.fromhex(admin_ok(sock, f"crypto sign-hex pkcs11 {uri} ECDSA-RAW {digest.hex()}"))
        sig = ecdsa_raw_to_der(raw)
        sig_alg = OID_ECDSA_SHA256
    elif alg in ("EC-P384", "ES384", "P-384"):
        digest = hashlib.sha384(tbs).digest()
        raw = bytes.fromhex(admin_ok(sock, f"crypto sign-hex pkcs11 {uri} ECDSA-RAW {digest.hex()}"))
        sig = ecdsa_raw_to_der(raw)
        sig_alg = OID_ECDSA_SHA384
    else:
        raise ValueError(f"unsupported CSR key algorithm {alg}")
    csr = tlv(0x30, tbs, tlv(0x30, sig_alg), tlv(0x03, b"\x00" + sig))
    return csr


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--admin", required=True)
    ap.add_argument("--uri", required=True)
    ap.add_argument("--alg", required=True)
    ap.add_argument("--cn", required=True)
    ap.add_argument("--dns", action="append", default=[])
    ap.add_argument("--ip", action="append", default=[])
    ap.add_argument("--out-der", required=True)
    ap.add_argument("--out-pem")
    args = ap.parse_args()
    csr = build_csr(args.admin, args.uri, args.alg, args.cn, args.dns, args.ip)
    with open(args.out_der, "wb") as f:
        f.write(csr)
    if args.out_pem:
        b64 = base64.encodebytes(csr).decode()
        with open(args.out_pem, "w") as f:
            f.write("-----BEGIN CERTIFICATE REQUEST-----\n" + b64 +
                    "-----END CERTIFICATE REQUEST-----\n")
    print(f"wrote CSR CN={args.cn} alg={args.alg} ({len(csr)} bytes)")


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print(f"make-csr: {e}", file=sys.stderr)
        sys.exit(1)
