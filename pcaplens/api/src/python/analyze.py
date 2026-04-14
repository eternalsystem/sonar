#!/usr/bin/env python3
"""
PcapLens — Main Scapy analysis script.
Usage: python3 analyze.py <filepath>
Outputs JSON to stdout.

Performance model:
  - PcapReader (streaming iterator) — never loads all packets into RAM
  - Single pass — stats + IOC + stream tracking all in one loop
  - Hard limits to keep processing and output bounded
"""

import sys
import json
import hashlib
import math
import re
import base64
from collections import defaultdict
from html import unescape as html_unescape
from urllib.parse import unquote_plus

MAX_PACKETS   = 200_000   # Hard stop: packets processed for stats
MAX_DISPLAY   =   5_000   # Packets sent to frontend table
MAX_STREAMS   =     100   # TCP streams to fully reassemble
MAX_SEGS      =     200   # Segments stored per stream
MAX_CONV      =   2_000   # Unique conversations tracked
PROGRESS_STEP =  10_000   # Log a progress line every N packets

def log(msg: str):
    print(f"[pcaplens] {msg}", file=sys.stderr, flush=True)

try:
    from scapy.all import PcapReader, TCP, UDP, IP, IPv6, DNS, Raw, ICMP, ARP
except ImportError as e:
    print(json.dumps({"error": f"Scapy not installed: {e}"}))
    sys.exit(1)

# ── IOC helpers (inlined to avoid a second pass) ──────────────────────────────

DOMAIN_RE    = re.compile(r"(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,6}")
UA_RE        = re.compile(r"User-Agent:\s*(.+?)(?:\r\n|\r|\n)", re.IGNORECASE)
HOST_RE      = re.compile(r"Host:\s*(.+?)(?:\r\n|\r|\n)", re.IGNORECASE)
_PRIV        = re.compile(
    r"^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.|127\.|169\.254\.|::1$|fe80:)"
)

# ── Credential extraction patterns ────────────────────────────────────────────

CRED_BASIC_RE      = re.compile(r"Authorization:\s*Basic\s+([A-Za-z0-9+/=]{4,})", re.IGNORECASE)
CRED_NTLM_RE       = re.compile(r"(?:Authorization|Proxy-Authorization):\s*NTLM\s+([A-Za-z0-9+/=]{20,})", re.IGNORECASE)
CRED_DIGEST_USER_RE= re.compile(r'Authorization:\s*Digest\s+[^\r\n]*?username="([^"]{1,128})"', re.IGNORECASE)
CRED_FTP_USER_RE   = re.compile(r"^USER\s+(\S{1,128})\s*$", re.IGNORECASE | re.MULTILINE)
CRED_FTP_PASS_RE   = re.compile(r"^PASS\s+(\S{1,128})\s*$", re.IGNORECASE | re.MULTILINE)
CRED_SMTP_PLAIN_RE = re.compile(r"AUTH PLAIN ([A-Za-z0-9+/=]{8,})", re.IGNORECASE)
CRED_POST_RE       = re.compile(
    r"(?:^|&)((?:username|user_?name|login|email|e-?mail|uname|userid|user_id"
    r"|password|passw(?:or)?d|passwd|pwd|secret|pass)"
    r"(?:%5B%5D|\[\])*)=([^&\s\r\n#]{1,200})",
    re.IGNORECASE | re.MULTILINE
)
_CRED_USER_FIELDS  = frozenset(["username","user_name","username","login","email","e-mail",
                                 "uname","userid","user_id","user"])
_CRED_PASS_FIELDS  = frozenset(["password","passw0rd","passwd","pwd","secret","pass","passphrase"])

# ── Hash & JWT detection patterns ─────────────────────────────────────────────

# Ordered most-specific → least-specific to avoid substring collisions
_HASH_PATTERNS: list = [
    ("bcrypt",      re.compile(r'\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}')),
    ("sha512crypt", re.compile(r'\$6\$[./A-Za-z0-9]{8,16}\$[./A-Za-z0-9]{86}')),
    ("sha256crypt", re.compile(r'\$5\$[./A-Za-z0-9]{8,16}\$[./A-Za-z0-9]{43}')),
    ("md5crypt",    re.compile(r'\$1\$[./A-Za-z0-9]{8}\$[./A-Za-z0-9]{22}')),
    ("NetNTLMv2",   re.compile(r'[A-Za-z0-9_.@-]{1,50}::[A-Za-z0-9_.@-]{1,50}:[A-Fa-f0-9]{16}:[A-Fa-f0-9]{32}:[A-Fa-f0-9]+')),
    ("sha512",      re.compile(r'(?<![A-Fa-f0-9])[A-Fa-f0-9]{128}(?![A-Fa-f0-9])')),
    ("sha256",      re.compile(r'(?<![A-Fa-f0-9])[A-Fa-f0-9]{64}(?![A-Fa-f0-9])')),
    ("sha1",        re.compile(r'(?<![A-Fa-f0-9])[A-Fa-f0-9]{40}(?![A-Fa-f0-9])')),
    ("md5",         re.compile(r'(?<![A-Fa-f0-9])[A-Fa-f0-9]{32}(?![A-Fa-f0-9])')),
]

_JWT_RE = re.compile(
    r'eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}'
)

# ── Encoding detection helpers ────────────────────────────────────────────────

def _entropy(data: bytes) -> float:
    """Shannon entropy in bits/byte (0..8)."""
    if not data:
        return 0.0
    counts: list = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    h = 0.0
    for c in counts:
        if c:
            p = c / n
            h -= p * math.log2(p)
    return round(h, 4)


def _printable_ratio(text: str) -> float:
    if not text:
        return 0.0
    return sum(1 for c in text if c.isprintable() or c in "\r\n\t") / len(text)


def _try_b64(s: str):
    """Try to base64-decode s. Returns (decoded_str, raw_bytes) or None."""
    stripped = re.sub(r"\s+", "", s)
    if len(stripped) < 8:
        return None
    if not re.match(r"^[A-Za-z0-9+/=]+$", stripped):
        return None
    padded = stripped + "=" * ((-len(stripped)) % 4)
    try:
        raw = base64.b64decode(padded)
    except Exception:
        return None
    try:
        txt = raw.decode("utf-8", errors="strict")
        if _printable_ratio(txt) > 0.70:
            return txt, raw
    except UnicodeDecodeError:
        pass
    latin = raw.decode("latin-1")
    if _printable_ratio(latin) > 0.85:
        return latin, raw
    return None


def _try_url(s: str):
    """Try URL decode. Returns decoded string or None."""
    if "%" not in s:
        return None
    if not re.search(r"%[0-9A-Fa-f]{2}", s):
        return None
    try:
        decoded = unquote_plus(s)
        return decoded if decoded != s else None
    except Exception:
        return None


def _try_html(s: str):
    """Try HTML entity decode. Returns decoded string or None."""
    if "&" not in s:
        return None
    if not re.search(r"&(?:#\d+|#x[0-9A-Fa-f]+|[a-zA-Z]+);", s):
        return None
    decoded = html_unescape(s)
    return decoded if decoded != s else None


def _try_hex(s: str):
    """Try hex decode. Returns decoded string or None."""
    cleaned = re.sub(r"[\s:\n\r]", "", s)
    if len(cleaned) < 8 or len(cleaned) % 2 != 0:
        return None
    if not re.match(r"^[A-Fa-f0-9]+$", cleaned):
        return None
    try:
        raw = bytes.fromhex(cleaned)
        decoded = raw.decode("utf-8", errors="strict")
        return decoded if _printable_ratio(decoded) > 0.70 else None
    except Exception:
        return None


def _decode_jwt_payload(s: str):
    """Find first JWT in s and decode its payload. Returns dict or None."""
    m = _JWT_RE.search(s)
    if not m:
        return None
    parts = m.group(0).split(".")
    if len(parts) < 2:
        return None
    result: dict = {"token": m.group(0)[:128]}
    for name, part in [("header", parts[0]), ("payload", parts[1])]:
        padded = part + "=" * ((-len(part)) % 4)
        try:
            result[name] = base64.urlsafe_b64decode(padded).decode("utf-8", errors="replace")
        except Exception:
            pass
    return result if len(result) > 1 else None


# Regex to find embedded base64 values inside structured text
_B64_AUTH_RE   = re.compile(r'(?:Authorization|Proxy-Authorization):\s*(?:Basic|Bearer|NTLM|PLAIN)\s+([A-Za-z0-9+/=]{8,})', re.IGNORECASE)
_B64_COOKIE_RE = re.compile(r'(?:Cookie|Set-Cookie):[^\r\n]*?=([A-Za-z0-9+/=]{24,})(?:[;\s\r\n]|$)', re.IGNORECASE)
_B64_FIELD_RE  = re.compile(r'(?:token|auth|key|secret|password|credential)["\s:=]+([A-Za-z0-9+/=]{24,})', re.IGNORECASE)


def _detect_encodings(text: str, max_layers: int = 5) -> list:
    """
    Peel encoding layers from text.
    First tries the full text as a single encoded blob.
    Then scans for embedded encoded sub-values (HTTP headers, JSON fields, etc.).
    Returns [{layer, type, decoded, field?}, ...].
    """
    layers: list = []
    current = text

    # ── Phase 1: whole-text layers (for SMTP AUTH blobs, ICMP payloads, etc.) ──
    for _ in range(max_layers):
        # 1. JWT (check before base64 – it is base64 but more specific)
        jwt = _decode_jwt_payload(current)
        if jwt:
            payload_str = jwt.get("payload", "")
            layers.append({"layer": len(layers) + 1, "type": "jwt",
                           "decoded": payload_str[:512]})
            current = payload_str
            continue
        # 2. URL encoding
        r = _try_url(current)
        if r:
            layers.append({"layer": len(layers) + 1, "type": "url_encoding", "decoded": r[:512]})
            current = r
            continue
        # 3. HTML entities
        r = _try_html(current)
        if r:
            layers.append({"layer": len(layers) + 1, "type": "html_entities", "decoded": r[:512]})
            current = r
            continue
        # 4. Base64 (full text)
        b64 = _try_b64(current.strip())
        if b64:
            txt, _ = b64
            layers.append({"layer": len(layers) + 1, "type": "base64", "decoded": txt[:512]})
            current = txt
            continue
        # 5. Hex (full text)
        r = _try_hex(current.strip())
        if r:
            layers.append({"layer": len(layers) + 1, "type": "hex_encoding", "decoded": r[:512]})
            current = r
            continue
        break  # nothing more found

    # ── Phase 2: scan for embedded encoded sub-values (only if whole-text failed) ──
    if not layers:
        seen_vals: set = set()

        # JWT anywhere in the payload (JSON body, query params, etc.)
        for m in _JWT_RE.finditer(text):
            val = m.group(0)
            if val[:32] in seen_vals:
                continue
            seen_vals.add(val[:32])
            jwt_info = _decode_jwt_payload(val)
            decoded  = jwt_info.get("payload", "") if jwt_info else ""
            layers.append({"layer": 1, "type": "jwt", "decoded": decoded[:512],
                           "field": "embedded JWT"})

        # HTTP Authorization / Basic / NTLM headers
        for m in _B64_AUTH_RE.finditer(text):
            val = m.group(1)
            if val[:16] in seen_vals:
                continue
            seen_vals.add(val[:16])
            b64 = _try_b64(val)
            if b64:
                txt, _ = b64
                layers.append({"layer": 1, "type": "base64", "decoded": txt[:512],
                               "field": "Authorization header"})

        # Cookie / Set-Cookie base64 values
        for m in _B64_COOKIE_RE.finditer(text):
            val = m.group(1)
            if val[:16] in seen_vals:
                continue
            seen_vals.add(val[:16])
            b64 = _try_b64(val)
            if b64:
                txt, _ = b64
                layers.append({"layer": 1, "type": "base64", "decoded": txt[:512],
                               "field": "Cookie value"})

        # JSON/form fields with encoded values
        for m in _B64_FIELD_RE.finditer(text):
            val = m.group(1)
            if val[:16] in seen_vals:
                continue
            seen_vals.add(val[:16])
            b64 = _try_b64(val)
            if b64:
                txt, _ = b64
                layers.append({"layer": 1, "type": "base64", "decoded": txt[:512],
                               "field": m.group(0).split('"')[0].strip()[:32]})

    return layers


def _detect_crypto_hints(raw_bytes: bytes, text: str) -> dict | None:
    """Detect encryption/compression signatures. Returns dict or None."""
    if len(raw_bytes) < 16:
        return None
    ent        = _entropy(raw_bytes)
    indicators: list = []

    if "-----BEGIN PGP" in text or "-----BEGIN GPG" in text:
        indicators.append("pgp_armor")

    if (raw_bytes[0] in (0x14, 0x15, 0x16, 0x17)
            and raw_bytes[1] == 0x03
            and raw_bytes[2] in range(5)):
        indicators.append("tls_record")

    if len(raw_bytes) >= 32 and len(raw_bytes) % 16 == 0:
        blocks = [raw_bytes[i:i + 16] for i in range(0, len(raw_bytes), 16)]
        if len(blocks) != len(set(blocks)):
            indicators.append("aes_ecb_pattern")

    if ent >= 7.0:
        indicators.append("high_entropy")
    elif ent >= 6.0:
        indicators.append("moderate_entropy")

    if not indicators:
        return None

    if "pgp_armor" in indicators:
        ctype = "PGP/GPG"
    elif "tls_record" in indicators:
        ctype = "TLS"
    elif "aes_ecb_pattern" in indicators:
        ctype = "AES-ECB"
    elif "high_entropy" in indicators:
        ctype = "encrypted_or_compressed"
    else:
        ctype = "binary_protocol"

    return {
        "likelyEncrypted": ent >= 7.0 or "pgp_armor" in indicators or "tls_record" in indicators,
        "type":            ctype,
        "entropy":         ent,
        "indicators":      indicators,
    }


def _extract_hashes_from_text(text: str, source: str) -> list:
    """Scan text for hash/JWT patterns. Returns [{type, value, decoded, source}]."""
    found: list = []
    seen:  set  = set()

    for m in _JWT_RE.finditer(text):
        val = m.group(0)
        key = ("jwt", val[:32])
        if key in seen:
            continue
        seen.add(key)
        parts   = val.split(".")
        decoded = None
        if len(parts) >= 2:
            try:
                padded  = parts[1] + "=" * ((-len(parts[1])) % 4)
                decoded = base64.urlsafe_b64decode(padded).decode("utf-8", errors="replace")
            except Exception:
                pass
        found.append({"type": "jwt", "value": val[:256], "decoded": decoded, "source": source})

    for htype, pattern in _HASH_PATTERNS:
        for m in pattern.finditer(text):
            val = m.group(0).strip()
            key = (htype, val[:32])
            if key in seen:
                continue
            seen.add(key)
            found.append({"type": htype, "value": val[:256], "decoded": None, "source": source})

    return found


# ── Kerberos ASN.1 DER parser ─────────────────────────────────────────────────

_KERBEROS_APP_TAGS = {
    0x6A: "AS-REQ",
    0x6B: "AS-REP",
    0x6C: "TGS-REQ",
    0x6D: "TGS-REP",
    0x6E: "AP-REQ",
    0x6F: "AP-REP",
    0x74: "KRB-CRED",
    0x7E: "KRB-ERROR",
}

_KRB_ETYPE_NAMES = {
    1: "DES-CBC-CRC", 3: "DES-CBC-MD5", 17: "AES128",
    18: "AES256",    23: "RC4-HMAC",   24: "RC4-HMAC-EXP",
}

# hashcat modes per etype for TGS-REP (Kerberoasting)
_KRB_TGS_MODES = {17: 19600, 18: 19700, 23: 13100}
# hashcat modes per etype for AS-REP roasting (only RC4 supported in hashcat 6.x)
_KRB_ASREP_MODES = {23: 18200}


def _der_tlv(data: bytes, pos: int):
    """Read one DER TLV at pos. Returns (tag, value_bytes, next_pos) or None."""
    if pos + 2 > len(data):
        return None
    tag = data[pos]; pos += 1
    lb  = data[pos]; pos += 1
    if lb < 0x80:
        length = lb
    elif lb == 0x80:
        return None  # indefinite length unsupported
    else:
        nb = lb & 0x7F
        if pos + nb > len(data):
            return None
        length = int.from_bytes(data[pos:pos + nb], "big")
        pos += nb
    end = min(pos + length, len(data))
    return tag, data[pos:end], end


def _krb_parse_encdata(seq_val: bytes):
    """
    Parse EncryptedData SEQUENCE body.
    Returns (etype: int, cipher_hex: str) or None.
    """
    etype = cipher_hex = None
    pos = 0
    while pos < len(seq_val):
        t = _der_tlv(seq_val, pos)
        if not t:
            break
        tag, val, pos = t
        if tag == 0xA0:          # etype [0]
            ei = _der_tlv(val, 0)
            if ei and ei[0] == 0x02 and 1 <= len(ei[1]) <= 4:
                etype = int.from_bytes(ei[1], "big", signed=True)
        elif tag == 0xA2:        # cipher [2]
            ot = _der_tlv(val, 0)
            if ot and ot[0] == 0x04:
                cipher_hex = ot[1].hex()
    return (etype, cipher_hex) if etype is not None and cipher_hex else None


def _krb_parse_principal(seq_val: bytes) -> str:
    """
    Parse PrincipalName SEQUENCE body.
    Returns 'component/component' string.
    """
    parts: list = []
    pos = 0
    while pos < len(seq_val):
        t = _der_tlv(seq_val, pos)
        if not t:
            break
        tag, val, pos = t
        if tag == 0xA1:          # name-string [1] SEQUENCE OF KerberosString
            sn = _der_tlv(val, 0)
            if sn and sn[0] == 0x30:
                sp = 0
                while sp < len(sn[1]):
                    st = _der_tlv(sn[1], sp)
                    if not st:
                        break
                    if st[0] in (0x1B, 0x1A, 0x0C):   # GeneralString / IA5 / UTF8
                        parts.append(st[1].decode("ascii", errors="replace"))
                    sp = st[2]
    return "/".join(parts)


def _krb_parse_realm(ctx_val: bytes) -> str:
    """Extract realm string from a context-tagged value wrapping a string TLV."""
    t = _der_tlv(ctx_val, 0)
    if t and t[0] in (0x1B, 0x1A, 0x0C):
        return t[1].decode("ascii", errors="replace")
    return ""


def _krb_extract_asrep(data: bytes):
    """
    Parse AS-REP [APPLICATION 11] and extract the crackable enc-part [6].
    enc-part [6] is encrypted with the user's password-derived key.
    (NOT the ticket, which is encrypted with krbtgt's key.)
    Returns (etype, cipher_hex, cname, crealm) or None.
    """
    outer = _der_tlv(data, 0)
    if not outer:
        return None
    seq = _der_tlv(outer[1], 0)
    if not seq or seq[0] != 0x30:
        return None

    cname = crealm = ""
    enc: tuple | None = None

    pos = 0
    while pos < len(seq[1]):
        t = _der_tlv(seq[1], pos)
        if not t:
            break
        tag, val, pos = t
        if tag == 0xA3:          # crealm [3]
            crealm = _krb_parse_realm(val)
        elif tag == 0xA4:        # cname [4]
            pn = _der_tlv(val, 0)
            if pn:
                cname = _krb_parse_principal(pn[1])
        elif tag == 0xA6:        # enc-part [6] — EncASRepPart (user's key)
            encseq = _der_tlv(val, 0)
            if encseq and encseq[0] == 0x30:
                enc = _krb_parse_encdata(encseq[1])

    if enc:
        etype, cipher_hex = enc
        return (etype, cipher_hex, cname, crealm)
    return None


def _krb_extract_tgsrep(data: bytes):
    """
    Parse TGS-REP [APPLICATION 13] and extract Ticket.enc-part [3].
    Ticket.enc-part is encrypted with the service account's long-term key.
    (NOT enc-part [6] which is encrypted with the client's session key.)
    Returns (etype, cipher_hex, sname, srealm) or None.
    """
    outer = _der_tlv(data, 0)
    if not outer:
        return None
    seq = _der_tlv(outer[1], 0)
    if not seq or seq[0] != 0x30:
        return None

    sname = srealm = ""
    ticket_enc: tuple | None = None

    pos = 0
    while pos < len(seq[1]):
        t = _der_tlv(seq[1], pos)
        if not t:
            break
        tag, val, pos = t
        if tag == 0xA5:          # ticket [5] Ticket ::= [APPLICATION 1]
            ticket_app = _der_tlv(val, 0)
            if not ticket_app or ticket_app[0] != 0x61:   # APPLICATION 1
                continue
            ticket_seq = _der_tlv(ticket_app[1], 0)
            if not ticket_seq or ticket_seq[0] != 0x30:
                continue
            tp = 0
            while tp < len(ticket_seq[1]):
                tt = _der_tlv(ticket_seq[1], tp)
                if not tt:
                    break
                ttag, tval, tp = tt
                if ttag == 0xA1:       # realm [1]
                    srealm = _krb_parse_realm(tval)
                elif ttag == 0xA2:     # sname [2]
                    pn = _der_tlv(tval, 0)
                    if pn:
                        sname = _krb_parse_principal(pn[1])
                elif ttag == 0xA3:     # enc-part [3] — service account's key
                    encseq = _der_tlv(tval, 0)
                    if encseq and encseq[0] == 0x30:
                        ticket_enc = _krb_parse_encdata(encseq[1])

    if ticket_enc:
        etype, cipher_hex = ticket_enc
        return (etype, cipher_hex, sname, srealm)
    return None


def _extract_kerberos_binary(raw_bytes: bytes) -> list:
    """
    Detect Kerberos ASN.1 messages and extract crackable hashes.
    Handles TCP (4-byte big-endian length prefix) and bare UDP ASN.1.

    AS-REP roasting  : cracks enc-part[6] (user's password-derived key).
    Kerberoasting    : cracks Ticket.enc-part[3] (service account's key).

    Returns [{type, value, decoded, source}, ...].
    """
    if len(raw_bytes) < 8:
        return []

    # Try bare ASN.1 (offset 0) and TCP-prefixed (offset 4).
    offsets = [0]
    tcp_len = int.from_bytes(raw_bytes[:4], "big")
    if 8 <= tcp_len <= len(raw_bytes) - 4:
        offsets.append(4)

    found:       list = []
    seen_cipher: set  = set()

    for off in offsets:
        data = raw_bytes[off:]
        if not data:
            continue
        tag = data[0]
        if tag not in _KERBEROS_APP_TAGS:
            continue

        # Validate: outer TLV must wrap a SEQUENCE.
        # Prevents false positives from cipher blobs that start with a KRB tag byte.
        outer = _der_tlv(data, 0)
        if outer is None:
            continue
        _, outer_val, _ = outer
        if len(outer_val) < 4 or outer_val[0] != 0x30:
            continue

        msg_name = _KERBEROS_APP_TAGS[tag]

        # ── AS-REP roasting ───────────────────────────────────────────────────
        if tag == 0x6B:
            r = _krb_extract_asrep(data)
            if not r:
                continue
            etype, cipher, cname, crealm = r
            # Checksum size: 32 hex (RC4) or 24 hex (AES HMAC-SHA1-96)
            ck = 24 if etype in (17, 18) else 32
            if cipher[:ck] in seen_cipher:
                continue
            seen_cipher.add(cipher[:ck])
            ename = _KRB_ETYPE_NAMES.get(etype, f"etype{etype}")
            identity = f"{cname}@{crealm}" if cname and crealm else (crealm or "?")
            hash_val = f"$krb5asrep${etype}${identity}:{cipher[:ck]}${cipher[ck:]}"
            mode = _KRB_ASREP_MODES.get(etype)
            if mode:
                mode_str = f"hashcat -m {mode}"
            else:
                mode_str = f"JohnTheRipper (no hashcat mode for {ename} AS-REP)"
            found.append({
                "type":    "krb5asrep",
                "value":   hash_val,
                "decoded": f"AS-REP roast {identity} ({ename}) — {mode_str}",
                "source":  "kerberos_asrep",
            })

        # ── Kerberoasting (TGS-REP) ───────────────────────────────────────────
        elif tag == 0x6D:
            r = _krb_extract_tgsrep(data)
            if not r:
                continue
            etype, cipher, sname, srealm = r
            # Checksum size: 32 hex (RC4) or 24 hex (AES HMAC-SHA1-96)
            ck = 24 if etype in (17, 18) else 32
            if cipher[:ck] in seen_cipher:
                continue
            seen_cipher.add(cipher[:ck])
            ename = _KRB_ETYPE_NAMES.get(etype, f"etype{etype}")
            mode = _KRB_TGS_MODES.get(etype)
            if etype == 23:
                # RC4: impacket convention wraps SPN in * *
                hash_val = f"$krb5tgs$23$*{sname}${srealm}$*${cipher[:ck]}${cipher[ck:]}"
            else:
                hash_val = f"$krb5tgs${etype}${sname}${srealm}${cipher[:ck]}${cipher[ck:]}"
            if mode:
                mode_str = f"hashcat -m {mode}"
            else:
                mode_str = f"hashcat (etype {etype} — check version)"
            found.append({
                "type":    "krb5tgs",
                "value":   hash_val,
                "decoded": f"Kerberoast {sname}@{srealm} ({ename}) — {mode_str}",
                "source":  "kerberos_tgsrep",
            })

        # ── Non-crackable messages (informational) ────────────────────────────
        else:
            if not any(f.get("decoded", "").startswith(msg_name) for f in found):
                found.append({
                    "type":    "kerberos",
                    "value":   data[:16].hex(),
                    "decoded": f"{msg_name} (not crackable)",
                    "source":  "kerberos_binary",
                })

    return found


# ── NTLMSSP binary parser ─────────────────────────────────────────────────────
_NTLMSSP_SIG = b"NTLMSSP\x00"


def _extract_ntlm_binary(raw_bytes: bytes) -> list:
    """
    Scan raw bytes for NTLMSSP messages.
    For Type-3 (auth), extract username, domain, and NT response hash.
    """
    found: list = []
    pos = 0
    while True:
        idx = raw_bytes.find(_NTLMSSP_SIG, pos)
        if idx == -1:
            break
        pos = idx + 1
        try:
            data = raw_bytes[idx:]
            if len(data) < 12:
                continue
            msg_type = int.from_bytes(data[8:12], "little")

            if msg_type == 2:
                # Type 2: Challenge — extract server challenge (8 bytes at offset 24)
                if len(data) >= 32:
                    challenge = data[24:32].hex()
                    found.append({
                        "type":    "NTLM_challenge",
                        "value":   challenge,
                        "decoded": "server challenge",
                        "source":  "NTLM_binary_type2",
                    })

            elif msg_type == 3:
                # Type 3: Authentication — extract NT response + username + domain
                if len(data) < 72:
                    continue

                # NT response: field descriptor at offset 20 (len, maxlen, offset)
                nt_len = int.from_bytes(data[20:22], "little")
                nt_off = int.from_bytes(data[24:28], "little")
                if nt_len == 0 or nt_off + nt_len > len(data):
                    continue
                nt_resp = data[nt_off:nt_off + nt_len]

                # Domain at offset 28
                dom_len = int.from_bytes(data[28:30], "little")
                dom_off = int.from_bytes(data[32:36], "little")
                domain  = ""
                if dom_len > 0 and dom_off + dom_len <= len(data):
                    domain = data[dom_off:dom_off + dom_len].decode("utf-16-le", errors="replace")

                # Username at offset 36
                uname_len = int.from_bytes(data[36:38], "little")
                uname_off = int.from_bytes(data[40:44], "little")
                username  = ""
                if uname_len > 0 and uname_off + uname_len <= len(data):
                    username = data[uname_off:uname_off + uname_len].decode("utf-16-le", errors="replace")

                label = username
                if domain:
                    label = f"{domain}\\{username}" if username else domain

                # NtProofStr = first 16 bytes of NT response (the HMAC-MD5)
                ntproof = nt_resp[:16].hex() if nt_len >= 16 else ""
                blob    = nt_resp[16:].hex() if nt_len > 16 else ""

                found.append({
                    "type":    "NetNTLMv2",
                    "value":   f"{label}::::{ntproof}:{blob}" if ntproof else nt_resp.hex(),
                    "decoded": label or "unknown user",
                    "source":  "NTLM_binary_type3",
                })
        except Exception:
            pass

    return found


def _analyze_segment(raw_bytes: bytes, text: str, encoding: str) -> dict:
    """Full static analysis of a segment. Returns analysis dict."""
    ent    = _entropy(raw_bytes)
    result: dict = {"entropy": ent, "size": len(raw_bytes), "encoding": encoding}

    if encoding == "utf8" and len(raw_bytes) <= 65536:
        layers = _detect_encodings(text)
        if layers:
            result["encodings"] = layers
        hashes = _extract_hashes_from_text(text, "raw")
        if layers:
            last = layers[-1]["decoded"]
            if isinstance(last, str):
                for h in _extract_hashes_from_text(last, f"layer_{len(layers)}"):
                    if not any(x["value"] == h["value"] for x in hashes):
                        hashes.append(h)
        if hashes:
            result["hashes"] = hashes

    # Binary protocol parsers — apply to ALL payloads
    binary_hashes: list = []
    binary_hashes.extend(_extract_ntlm_binary(raw_bytes))
    binary_hashes.extend(_extract_kerberos_binary(raw_bytes))
    if binary_hashes:
        existing = result.get("hashes", [])
        existing.extend(binary_hashes)
        result["hashes"] = existing

    crypto = _detect_crypto_hints(raw_bytes, text if encoding == "utf8" else "")
    if crypto:
        result["crypto"] = crypto

    return result


def _extract_creds(payload: str, src_ip, dst_ip, src_port, dst_port,
                   proto: str, ts: float, t0: float, seen: set) -> list:
    """Extract credentials from a decoded UTF-8 TCP payload string."""
    found = []

    def _add(ctype, username, password, context):
        sig = (ctype, src_ip, dst_ip, str(src_port), str(dst_port),
               str(username)[:64], str(password)[:64])
        if sig in seen:
            return
        seen.add(sig)
        found.append({
            "type":     ctype,
            "protocol": proto,
            "srcIp":    src_ip, "dstIp":    dst_ip,
            "srcPort":  src_port, "dstPort": dst_port,
            "username": username,
            "password": password,
            "context":  context,
            "timestamp": round((ts - t0) * 1000),
        })

    # HTTP Basic Auth
    for m in CRED_BASIC_RE.finditer(payload):
        try:
            raw = base64.b64decode(m.group(1) + "==").decode("utf-8", errors="replace")
            if ":" in raw:
                user, _, pwd = raw.partition(":")
                _add("HTTP_BASIC", user.strip(), pwd, "HTTP Basic Auth")
        except Exception:
            pass

    # HTTP Digest (only username visible)
    for m in CRED_DIGEST_USER_RE.finditer(payload):
        _add("HTTP_DIGEST", m.group(1), None, "HTTP Digest Auth")

    # NTLM Type-3 (auth message carries the hash)
    for m in CRED_NTLM_RE.finditer(payload):
        try:
            data = base64.b64decode(m.group(1) + "==")
            if data[:8] == b"NTLMSSP\x00" and len(data) > 8 and data[8] == 3:
                # Parse username from Type-3 message
                try:
                    uname_len    = int.from_bytes(data[36:38], "little")
                    uname_off    = int.from_bytes(data[40:44], "little")
                    uname        = data[uname_off:uname_off + uname_len].decode("utf-16-le", errors="replace")
                except Exception:
                    uname = None
                _add("NTLM_AUTH", uname, f"<NTLM hash: {data.hex()[:64]}…>", "NTLM Authentication")
        except Exception:
            pass

    # FTP
    if dst_port == 21 or src_port == 21:
        for m in CRED_FTP_USER_RE.finditer(payload):
            _add("FTP_USER", m.group(1), None, "FTP Login")
        for m in CRED_FTP_PASS_RE.finditer(payload):
            _add("FTP_PASS", None, m.group(1), "FTP Login")

    # SMTP AUTH PLAIN
    if dst_port in (25, 587, 465) or src_port in (25, 587, 465):
        for m in CRED_SMTP_PLAIN_RE.finditer(payload):
            try:
                raw   = base64.b64decode(m.group(1) + "==").decode("utf-8", errors="replace")
                parts = raw.split("\x00")
                if len(parts) >= 3:
                    _add("SMTP_AUTH", parts[1] or parts[0], parts[2], "SMTP AUTH PLAIN")
            except Exception:
                pass

    # HTTP POST / PUT form-urlencoded
    if "POST " in payload or "PUT " in payload:
        ct_lower = payload.lower()
        if "application/x-www-form-urlencoded" in ct_lower:
            sep = payload.find("\r\n\r\n")
            body = payload[sep + 4:] if sep != -1 else ""
            for m in CRED_POST_RE.finditer(body):
                field = re.sub(r'[%\[\]].*', '', m.group(1).lower())
                try:
                    value = unquote_plus(m.group(2))
                except Exception:
                    value = m.group(2)
                if field in _CRED_USER_FIELDS:
                    _add("HTTP_FORM", value, None, "HTTP POST Form")
                elif field in _CRED_PASS_FIELDS:
                    _add("HTTP_FORM", None, value, "HTTP POST Form")

    # High-confidence hash patterns (bcrypt, sha-crypt, NetNTLMv2 — first 5 in list)
    for htype, pattern in _HASH_PATTERNS[:5]:
        for m in pattern.finditer(payload):
            _add("HASH_CAPTURE", None, m.group(0).strip(), f"{htype} hash")

    # JWT Bearer tokens
    for m in re.finditer(
        r"Authorization:\s*Bearer\s+(eyJ[A-Za-z0-9_.-]{10,})",
        payload, re.IGNORECASE
    ):
        _add("HASH_CAPTURE", None, m.group(1)[:512], "JWT Bearer token")
    for m in re.finditer(
        r"(?:access_token|id_token|token)[=:]\s*(eyJ[A-Za-z0-9_.-]{10,})",
        payload, re.IGNORECASE
    ):
        _add("HASH_CAPTURE", None, m.group(1)[:512], "JWT token parameter")

    return found

def is_private(ip: str) -> bool:
    return bool(_PRIV.match(ip))


def get_protocol(pkt) -> str:
    if TCP in pkt:
        d, s = pkt[TCP].dport, pkt[TCP].sport
        if d in (80, 8080) or s in (80, 8080): return "HTTP"
        if d in (443, 8443) or s in (443, 8443): return "TLS"
        if d == 22 or s == 22:   return "SSH"
        if d == 21 or s == 21:   return "FTP"
        if d == 25 or s == 25:   return "SMTP"
        if d == 88 or s == 88:   return "Kerberos"
        if d == 389 or s == 389: return "LDAP"
        if d == 445 or s == 445: return "SMB"
        if d == 135 or s == 135: return "RPC"
        return "TCP"
    if UDP in pkt:
        d, s = pkt[UDP].dport, pkt[UDP].sport
        if d == 53  or s == 53:  return "DNS"
        if d in (67, 68):        return "DHCP"
        if d == 88  or s == 88:  return "Kerberos"
        if d == 123 or s == 123: return "NTP"
        return "UDP"
    if ICMP in pkt: return "ICMP"
    if ARP  in pkt: return "ARP"
    return "Other"


def analyze(filepath: str) -> dict:
    log(f"Opening: {filepath}")

    # ── accumulators ──────────────────────────────────────────────────────────
    protocol_counts: dict = defaultdict(int)
    talker_stats:    dict = defaultdict(lambda: {"packets": 0, "bytes": 0, "sent": 0, "received": 0})
    conversations:   dict = {}       # conv_key → conv dict (capped at MAX_CONV)
    stream_segs:     dict = {}       # stream_id → {meta, segments:[]}
    all_ips:         set  = set()
    ioc_ips:         set  = set()
    ioc_domains:     set  = set()
    ioc_user_agents: set  = set()
    ioc_hashes:      set  = set()
    credentials:     list = []
    seen_creds:      set  = set()

    parsed_packets = []
    timestamps     = []
    total_read     = 0
    first_ts       = None

    try:
        reader = PcapReader(filepath)
    except Exception as e:
        return {"error": f"Failed to open pcap: {e}"}

    log("Starting single-pass analysis…")

    # ── SINGLE PASS ───────────────────────────────────────────────────────────
    with reader:
        for pkt in reader:
            total_read += 1

            # Progress log
            if total_read % PROGRESS_STEP == 0:
                log(f"  {total_read:,} packets processed…")

            if total_read > MAX_PACKETS:
                log(f"  Packet limit ({MAX_PACKETS:,}) reached — stopping early")
                break

            ts = float(pkt.time)
            if first_ts is None:
                first_ts = ts
            timestamps.append(ts)

            proto   = get_protocol(pkt)
            src_ip  = dst_ip  = None
            src_port = dst_port = None
            flags   = []
            info    = ""

            if IP in pkt:
                src_ip, dst_ip = pkt[IP].src, pkt[IP].dst
            elif IPv6 in pkt:
                src_ip, dst_ip = pkt[IPv6].src, pkt[IPv6].dst

            if TCP in pkt:
                src_port, dst_port = pkt[TCP].sport, pkt[TCP].dport
                f = pkt[TCP].flags
                if f & 0x02: flags.append("SYN")
                if f & 0x10: flags.append("ACK")
                if f & 0x01: flags.append("FIN")
                if f & 0x04: flags.append("RST")
                if f & 0x08: flags.append("PSH")
                if f & 0x20: flags.append("URG")
                info = f"{src_ip}:{src_port} → {dst_ip}:{dst_port} [{','.join(flags)}]"

            elif UDP in pkt:
                src_port, dst_port = pkt[UDP].sport, pkt[UDP].dport
                if proto == "DNS" and DNS in pkt and pkt[DNS].qd:
                    try:
                        qname = pkt[DNS].qd.qname.decode("utf-8", errors="replace")
                        info  = f"DNS {qname}"
                        clean = qname.rstrip(".")
                        if clean and not clean.endswith(".local") and len(clean) > 3:
                            ioc_domains.add(clean)
                    except Exception:
                        info = "DNS query"
                else:
                    info = f"{src_ip}:{src_port} → {dst_ip}:{dst_port}"

            elif ICMP in pkt:
                info = f"ICMP type={pkt[ICMP].type} {src_ip} → {dst_ip}"
            elif ARP  in pkt:
                info = f"ARP {pkt[ARP].psrc} → {pkt[ARP].pdst}"

            protocol_counts[proto] += 1
            pkt_len = len(pkt)

            # ── Conversations (capped) ────────────────────────────────────────
            if src_ip and dst_ip:
                all_ips.add(src_ip)
                all_ips.add(dst_ip)
                talker_stats[src_ip]["packets"] += 1
                talker_stats[src_ip]["bytes"]   += pkt_len
                talker_stats[src_ip]["sent"]    += pkt_len
                talker_stats[dst_ip]["received"] += pkt_len

                if len(conversations) < MAX_CONV or (
                    ck := tuple(sorted([f"{src_ip}:{src_port or 0}", f"{dst_ip}:{dst_port or 0}"]))
                ) in conversations:
                    ck = tuple(sorted([f"{src_ip}:{src_port or 0}", f"{dst_ip}:{dst_port or 0}"]))
                    if ck not in conversations:
                        conversations[ck] = {
                            "packets": 0, "bytes": 0, "proto": proto,
                            "src_ip": src_ip, "dst_ip": dst_ip,
                            "src_port": src_port, "dst_port": dst_port,
                            "start_ts": ts, "end_ts": ts,
                        }
                    c = conversations[ck]
                    c["packets"] += 1
                    c["bytes"]   += pkt_len
                    c["proto"]    = proto
                    if ts < c["start_ts"]: c["start_ts"] = ts
                    if ts > c["end_ts"]:   c["end_ts"]   = ts

                # IOC: external IPs
                for ip in (src_ip, dst_ip):
                    if ip and not is_private(ip):
                        ioc_ips.add(ip)

            # ── TCP stream reassembly + credential extraction ─────────────────
            # Use pkt[TCP].payload bytes directly: Scapy may dissect known
            # protocols (Kerberos port 88, DNS, etc.) into their own layers,
            # making Raw absent even when there is payload data.
            _tcp_pay = bytes(pkt[TCP].payload) if TCP in pkt else b""
            if TCP in pkt and src_ip and dst_ip and _tcp_pay:
                pair      = tuple(sorted([(src_ip, src_port), (dst_ip, dst_port)]))
                stream_id = hashlib.md5(str(pair).encode()).hexdigest()[:16]
                is_c      = (src_ip, src_port) == pair[0]

                # Decode payload once
                raw_payload = _tcp_pay
                try:
                    decoded  = raw_payload.decode("utf-8", errors="strict")
                    encoding = "utf8"
                except UnicodeDecodeError:
                    decoded  = raw_payload.hex()
                    encoding = "hex"

                # Credential extraction — text payloads
                if encoding == "utf8" and first_ts is not None:
                    new_creds = _extract_creds(
                        decoded, src_ip, dst_ip, src_port, dst_port,
                        proto, ts, first_ts, seen_creds
                    )
                    credentials.extend(new_creds)

                # Credential extraction — binary protocols (NTLM, Kerberos)
                # Only crackable/meaningful types are stored as credentials.
                # "kerberos" is the fallback for non-crackable messages (AS-REQ etc.)
                # and is intentionally excluded here.
                _CRACKABLE = {"NetNTLMv2", "ntlm_challenge", "krb5asrep", "krb5tgs"}
                _CTYPE_MAP  = {"NetNTLMv2": "NTLM_AUTH", "ntlm_challenge": "NTLM_AUTH"}
                if first_ts is not None:
                    bin_hits = _extract_ntlm_binary(raw_payload) + _extract_kerberos_binary(raw_payload)
                    for h in bin_hits:
                        if h["type"] not in _CRACKABLE:
                            continue
                        sig = ("BIN", h["type"], src_ip, dst_ip,
                               str(src_port), str(dst_port), h["value"][:64])
                        if sig not in seen_creds:
                            seen_creds.add(sig)
                            ctype = _CTYPE_MAP.get(h["type"], "HASH_CAPTURE")
                            credentials.append({
                                "type":      ctype,
                                "protocol":  proto,
                                "srcIp":     src_ip,   "dstIp":    dst_ip,
                                "srcPort":   src_port, "dstPort":  dst_port,
                                "username":  None,
                                "password":  h["value"],
                                "context":   h["decoded"],
                                "timestamp": round((ts - first_ts) * 1000),
                            })

                # Stream storage (capped)
                if stream_id not in stream_segs:
                    if len(stream_segs) < MAX_STREAMS:
                        stream_segs[stream_id] = {
                            "srcIp": pair[0][0], "srcPort": pair[0][1],
                            "dstIp": pair[1][0], "dstPort": pair[1][1],
                            "protocol": proto, "segments": [],
                        }

                if stream_id in stream_segs:
                    seg_list = stream_segs[stream_id]["segments"]
                    if len(seg_list) < MAX_SEGS:
                        seg_analysis = _analyze_segment(raw_payload, decoded, encoding)
                        seg_list.append({
                            "direction": "client" if is_c else "server",
                            "timestamp": round((ts - first_ts) * 1000, 3),
                            "payload":   decoded,
                            "encoding":  encoding,
                            "analysis":  seg_analysis,
                        })

                        # Binary hashes from segment analysis are already handled
                        # by the _CRACKABLE binary extraction loop above.
                        # Text-based hashes (bcrypt, sha-crypt, NetNTLMv2 in plaintext,
                        # JWT Bearer tokens) come from _extract_creds below.

                        # IOC: HTTP headers
                        if encoding == "utf8":
                            for m in UA_RE.finditer(decoded):
                                ua = m.group(1).strip()
                                if ua: ioc_user_agents.add(ua)
                            for m in HOST_RE.finditer(decoded):
                                host = m.group(1).strip().split(":")[0]
                                if host and DOMAIN_RE.match(host):
                                    ioc_domains.add(host)
                            if len(decoded) > 512 and ("HTTP/1" in decoded or "HTTP/2" in decoded):
                                idx = decoded.find("\r\n\r\n")
                                if idx != -1:
                                    body = raw_payload[idx + 4:]
                                    if len(body) > 256:
                                        ioc_hashes.add(hashlib.md5(body).hexdigest())

            # ── ICMP echo payload capture ─────────────────────────────────────
            if ICMP in pkt and pkt[ICMP].type in (0, 8) and Raw in pkt and src_ip and dst_ip:
                icmp_id  = int(getattr(pkt[ICMP], "id", 0))
                p_sorted = tuple(sorted([src_ip, dst_ip]))
                icmp_sid = "icmp_" + hashlib.md5(
                    f"{p_sorted[0]},{p_sorted[1]},{icmp_id}".encode()
                ).hexdigest()[:12]

                if icmp_sid not in stream_segs and len(stream_segs) < MAX_STREAMS:
                    stream_segs[icmp_sid] = {
                        "srcIp": src_ip, "srcPort": None,
                        "dstIp": dst_ip, "dstPort": None,
                        "protocol": "ICMP", "segments": [],
                    }

                if icmp_sid in stream_segs:
                    seg_list = stream_segs[icmp_sid]["segments"]
                    if len(seg_list) < MAX_SEGS:
                        raw_icmp = bytes(pkt[Raw])
                        try:
                            icmp_txt = raw_icmp.decode("utf-8", errors="strict")
                            icmp_enc = "utf8"
                        except UnicodeDecodeError:
                            icmp_txt = raw_icmp.hex()
                            icmp_enc = "hex"
                        seg_list.append({
                            "direction": "client" if pkt[ICMP].type == 8 else "server",
                            "timestamp": round((ts - first_ts) * 1000, 3),
                            "payload":   icmp_txt,
                            "encoding":  icmp_enc,
                            "analysis":  _analyze_segment(raw_icmp, icmp_txt, icmp_enc),
                        })

            # ── Display packets (capped) ──────────────────────────────────────
            if len(parsed_packets) < MAX_DISPLAY:
                # Compute streamId for TCP and ICMP packets
                pkt_stream_id = None
                if TCP in pkt and src_ip and dst_ip and src_port and dst_port:
                    _pair = tuple(sorted([(src_ip, src_port), (dst_ip, dst_port)]))
                    pkt_stream_id = hashlib.md5(str(_pair).encode()).hexdigest()[:16]
                elif ICMP in pkt and pkt[ICMP].type in (0, 8) and src_ip and dst_ip:
                    _icmp_id  = int(getattr(pkt[ICMP], "id", 0))
                    _p_sorted = tuple(sorted([src_ip, dst_ip]))
                    pkt_stream_id = "icmp_" + hashlib.md5(
                        f"{_p_sorted[0]},{_p_sorted[1]},{_icmp_id}".encode()
                    ).hexdigest()[:12]

                dp: dict = {
                    "id":           total_read - 1,
                    "timestamp":    round((ts - first_ts) * 1000, 3),
                    "absTimestamp": round(ts * 1000),
                    "srcIp":        src_ip,
                    "dstIp":        dst_ip,
                    "srcPort":      src_port,
                    "dstPort":      dst_port,
                    "protocol":     proto,
                    "length":       pkt_len,
                    "flags":        flags,
                    "info":         info or f"{proto} packet",
                }
                if pkt_stream_id:
                    dp["streamId"] = pkt_stream_id
                parsed_packets.append(dp)

    # ── END OF PASS ───────────────────────────────────────────────────────────
    log(f"Pass complete: {total_read:,} packets, {len(conversations):,} convs, "
        f"{len(stream_segs)} streams, {len(credentials)} credentials")

    # Remove streamId from display packets whose stream has no recorded segments
    stream_ids_with_data = {sid for sid, s in stream_segs.items() if s["segments"]}
    for dp in parsed_packets:
        if dp.get("streamId") and dp["streamId"] not in stream_ids_with_data:
            del dp["streamId"]

    t0 = first_ts or 0

    # Sort stream segments
    for s in stream_segs.values():
        s["segments"].sort(key=lambda x: x["timestamp"])

    streams = {
        sid: {"streamId": sid, **data}
        for sid, data in stream_segs.items()
    }

    # Build conv list
    conv_list = []
    for ck, data in conversations.items():
        cid = hashlib.md5(str(ck).encode()).hexdigest()[:12]
        # Lookup stream by port pair
        pair_key = tuple(sorted([(data["src_ip"], data["src_port"] or 0), (data["dst_ip"], data["dst_port"] or 0)]))
        sid      = hashlib.md5(str(pair_key).encode()).hexdigest()[:16]
        conv_streams = [sid] if sid in streams else []
        conv_list.append({
            "id":        cid,
            "srcIp":     data["src_ip"],
            "dstIp":     data["dst_ip"],
            "srcPort":   data["src_port"],
            "dstPort":   data["dst_port"],
            "protocol":  data["proto"],
            "packets":   data["packets"],
            "bytes":     data["bytes"],
            "startTime": round((data["start_ts"] - t0) * 1000),
            "endTime":   round((data["end_ts"]   - t0) * 1000),
            "streams":   conv_streams,
        })

    # Top talkers (top 20)
    top_talkers = sorted(
        [{"ip": ip, **s} for ip, s in talker_stats.items()],
        key=lambda x: x["bytes"], reverse=True
    )[:20]

    # Unique ports from display packets
    all_ports: set = set()
    for p in parsed_packets:
        if p["srcPort"]: all_ports.add(p["srcPort"])
        if p["dstPort"]: all_ports.add(p["dstPort"])

    duration_ms = round((timestamps[-1] - timestamps[0]) * 1000) if len(timestamps) > 1 else 0

    log(f"Done: {duration_ms}ms capture, {len(conv_list)} conversations, "
        f"{len(ioc_ips)} IOC IPs, {len(credentials)} credentials")

    return {
        "summary": {
            "packetCount":       total_read,
            "durationMs":        duration_ms,
            "startTime":         t0,
            "endTime":           timestamps[-1] if timestamps else None,
            "captureInterfaces": [],
            "protocols":         dict(protocol_counts),
            "topTalkers":        top_talkers,
            "uniqueIps":         len(all_ips),
            "uniquePorts":       len(all_ports),
        },
        "packets":       parsed_packets,
        "conversations": conv_list,
        "streams":       streams,
        "iocs": {
            "ips":        sorted(ioc_ips),
            "domains":    sorted(ioc_domains),
            "ja3":        [],
            "userAgents": sorted(ioc_user_agents),
            "hashes":     sorted(ioc_hashes),
        },
        "credentials": credentials,
    }


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(json.dumps({"error": "Usage: analyze.py <filepath>"}))
        sys.exit(1)

    result = analyze(sys.argv[1])
    print(json.dumps(result))
