#!/usr/bin/env python3
"""Generate a PEM/PKCS#10 CSR for an EC P-256 key held in a PKCS#11 token.

Uses the running Arremon admin crypto provider, so the private key never leaves
the SoftHSM/HSM token:
  crypto public-key pkcs11 <uri>
  crypto sign-hex pkcs11 <uri> ECDSA-RAW <sha256-hex>
Adapted from the Arremon PKCS#11 example's CSR helper.
"""
import argparse
import base64
import hashlib
import socket
import sys

OID_ECDSA_SHA256 = bytes.fromhex("06082a8648ce3d040302")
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


def admin_ok(sock_path, line):
    out = admin_command(sock_path, line)
    if not out.startswith("OK "):
        raise RuntimeError(f"admin command failed: {line[:80]} -> {out[:200]}")
    return out[3:].strip()


def ecdsa_raw_to_der(raw):
    if len(raw) % 2:
        raise ValueError("odd ECDSA raw signature length")
    half = len(raw) // 2
    return tlv(0x30, der_int_unsigned(raw[:half]), der_int_unsigned(raw[half:]))


def build_csr(sock_path, uri, cn, sans_dns, sans_ip):
    spki = bytes.fromhex(admin_ok(sock_path, f"crypto public-key pkcs11 {uri}"))
    cn_utf8 = tlv(0x0C, cn.encode())
    atv = tlv(0x30, OID_CN, cn_utf8)
    subject = tlv(0x30, tlv(0x31, atv))
    gens = [tlv(0x82, d.encode()) for d in sans_dns]
    for ip in sans_ip:
        parts = [int(x) for x in ip.split(".")]
        if len(parts) != 4 or any(p < 0 or p > 255 for p in parts):
            raise ValueError("only IPv4 SANs are supported")
        gens.append(tlv(0x87, bytes(parts)))
    san_value = tlv(0x30, *gens)
    extensions = tlv(0x30, tlv(0x30, OID_SAN, tlv(0x04, san_value)))
    attrs = tlv(0xA0, tlv(0x30, OID_EXT_REQ, tlv(0x31, extensions)))
    tbs = tlv(0x30, VERSION_ZERO, subject, spki, attrs)
    digest = hashlib.sha256(tbs).hexdigest()
    raw = bytes.fromhex(admin_ok(sock_path, f"crypto sign-hex pkcs11 {uri} ECDSA-RAW {digest}"))
    sig = ecdsa_raw_to_der(raw)
    return tlv(0x30, tbs, tlv(0x30, OID_ECDSA_SHA256), tlv(0x03, b"\x00" + sig))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--admin", required=True)
    ap.add_argument("--uri", required=True)
    ap.add_argument("--cn", default="localhost")
    ap.add_argument("--dns", action="append", default=[])
    ap.add_argument("--ip", action="append", default=[])
    ap.add_argument("--out-der", required=True)
    ap.add_argument("--out-pem", required=True)
    args = ap.parse_args()
    csr = build_csr(args.admin, args.uri, args.cn, args.dns, args.ip)
    with open(args.out_der, "wb") as f:
        f.write(csr)
    b64 = base64.encodebytes(csr).decode()
    with open(args.out_pem, "w") as f:
        f.write("-----BEGIN CERTIFICATE REQUEST-----\n" + b64 +
                "-----END CERTIFICATE REQUEST-----\n")
    print(f"wrote CSR CN={args.cn} ({len(csr)} bytes)")


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print(f"hsm-make-csr: {e}", file=sys.stderr)
        sys.exit(1)
