#!/usr/bin/env python3
"""
Check a Captilo certificate without Captilo.

Needs the Python 3.8+ standard library, Poppler's pdftotext (only to read the text
printed on the page), and a public Sonic RPC endpoint. No Captilo server is contacted.

    python3 verify_captilo_certificate.py certificate.pdf
    python3 verify_captilo_certificate.py certificate.pdf --rpc https://rpc.soniclabs.com --poppler "C:\\poppler\\bin"

Options for the eIDAS timestamp:
    --tsa-list services.json   accept the timestamp services in this file as well (the
                               shape of VERIFICATION_RULES.md 8.2: {"tsas": [...]}); a
                               result from them says so on its line
    --save-timestamp DIR       write each verified proof's token as DIR/<eventId>.tst (DER),
                               with <eventId>.txt holding the imprint recipe and the command
                               openssl ts -verify -digest <imprint> -in <eventId>.tst -token_in -CAfile <root.pem>
                               (<eventId>__<certificate file>.tst when another certificate's
                               different token of the same proof is already in DIR)

It applies the rules captilo.app and the Captilo app apply (VERIFICATION_RULES.md),
in its own code:

  The file, before anything is looked up
    - one revision only: one cross-reference section, one trailer, one %%EOF. A file
      saved again after issue (an incremental update) is "edited after issue";
    - every object where the cross-reference says it is, no object number twice, no
      object left out. Otherwise two PDF readers could show two different files;
    - one page per proof, at most 20 proofs;
    - each page draws only what the app draws: exactly one JPEG photo, upright, not
      stretched, fully on the page and at least 200 pt on its longer side; at most two
      other images (the logo and the QR code), each at most 100 pt, neither over the
      photo; only Type 1 fonts; no patterns, shadings, layers, clipping, transparency,
      inline images, drawn forms or Type 3 glyphs; no scripts; no added annotations;
    - the record printed on the page is the embedded record, character for character.

  Each proof
    - Picture hash: SHA-256 of the JPEG the proof's page DRAWS (not the largest image);
    - Metadata hash: SHA-256 of the embedded canonical record (metaCanon), byte for byte;
    - both must equal the record in the Captilo registry on Sonic under the Event ID.
    - Online or offline: offline when the signed record says so OR the registry's
      version byte says no nonce was consumed (proofs anchored since 2026-09-04 08:21:52 UTC).

  The eIDAS timestamp token (VERIFICATION_RULES.md 8), per proof, only when the chain
  VERIFIED it, beside the verdict and never changing it:
    - the RFC 3161 token the certificate carries ("tst" beside metaCanon), read as DER;
    - its signer certificate signed by a timestamp service on the list in this script
      (APED, Greece, today), checked with that service's CA certificate from the list,
      never one from the token; both valid at the stamp's time; the signer only for
      timestamping; the signed attributes and the signature (RSA PKCS#1 v1.5 or PSS,
      ECDSA P-256/P-384, written out below with the standard library);
    - the imprint, from the values checked above:
      SHA-256(UTF-8("captilo-eidas-v1:" + eventId + ":" + pictureHash + ":" + metadataHash))
      covers the photo and its record; the picture hash alone covers the photo only;
    - "qualified" only inside the list's qualified period AND with the service's own
      qcStatement (0.4.0.19422.1.1) in the token.
    No address in the token is opened (no AIA, CRL, OCSP, no call to the service), so
    revocation is not checked: the EU validator (DSS) does that.

Exit code 0 means every proof is VERIFIED. 1: not verified. 2: not a current Captilo
certificate. 3: the blockchain could not be read (try again; this is not a verdict).
"""
import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.request
import zlib
from datetime import datetime, timezone
from decimal import Decimal, ROUND_HALF_UP

# CaptiloProofRegistryV2 on Sonic mainnet (chain ID 146). Every certificate's
# "Sonic TX" link shows this address as the transaction's recipient.
REGISTRY = "0x3A6873D7A36E3FcD89AF557a24de2DaAFf09cB9b"
SONIC_CHAIN_ID = 146
GET_PROOF = "0x1b80bb3a"  # getProof(bytes32)
DEFAULT_RPC = "https://rpc.soniclabs.com"
# The registry's version byte: 3 = the server consumed a capture nonce (online). It
# decides only for proofs anchored at or after this instant (captilo-backend
# PROOF_VERSION_BYTE_SINCE); before it every proof carries 2 and the byte says nothing.
VERSION_NONCE_VERIFIED = 3
VERSION_BYTE_SINCE = int(datetime(2026, 9, 4, 8, 21, 52, tzinfo=timezone.utc).timestamp())

MAX_PROOFS = 20
MAX_STREAM = 8 << 20        # any stream, inflated
MAX_TOTAL = 32 << 20        # all streams together
MAX_CONTENT = 1 << 20       # one page's drawing instructions
MIN_PHOTO_SIDE = 200        # pt, the photo's longer side (the app draws at least 240)
MAX_OTHER_SIDE = 100        # pt, logo 94 x 30, QR code 56 or 62
MAX_OTHER_IMAGES = 2
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
FORMATS = [
    ("MULTI_PROOF", "captilo.multiproof.metadata", "CAPTILO_V3_MULTI_START", "CAPTILO_V3_MULTI_END"),
    ("SINGLE_PROOF", "captilo.metadata", "CAPTILO_V2_META_START", "CAPTILO_V2_META_END"),
]
RECORD_FIELDS = {"captilo.metadata", "captilo.multiproof.metadata", "captilo.report"}
REPORT_FIELD, REPORT_START, REPORT_END = "captilo.report", "CAPTILO_R1_START", "CAPTILO_R1_END"
# The app's template names (src/reports/templates.ts, English); an unknown id reads "Report".
REPORT_TEMPLATE_NAMES = {"job-completion": "Job completion", "installation": "Installation report",
                         "rental-handover": "Rental handover", "boundary-walk": "Boundary walk",
                         "field-check": "Field check", "open-walk": "Open walk"}
REPORT_RESOURCE_KEYS = {"Font", "XObject", "ExtGState", "ColorSpace", "ProcSet"}
PHOTO_KEYS = {"Type", "Subtype", "Width", "Height", "ColorSpace", "BitsPerComponent", "Filter", "Length"}
RESOURCE_KEYS = {"Font", "XObject", "ExtGState", "ColorSpace", "ProcSet"}
FORBIDDEN_OPS = {"W", "W*", "gs", "BI", "ID", "EI", "sh", "Tr", "BMC", "BDC", "EMC", "MP", "DP", "BX", "EX", "d0", "d1"}


class NotACertificate(Exception):
    pass


class Unreadable(Exception):
    pass


class Name(str):
    pass


class Ref(tuple):
    pass


class HexOrText(bytes):
    pass


class Stream:
    def __init__(self, d, raw):
        self.d, self.raw = d, raw


# ---------------------------------------------------------------------------
# Reading PDF syntax
# ---------------------------------------------------------------------------

WS = b" \t\n\r\x0c\x00"
DELIM = b"()<>[]{}/%"


class Reader:
    def __init__(self, b, pos=0, end=None):
        self.b, self.p, self.end = b, pos, len(b) if end is None else end
        self.refs = set()  # every object number a parsed value refers to

    def at(self, kw):
        if self.b[self.p:self.p + len(kw)] != kw:
            return False
        nxt = self.p + len(kw)
        return nxt >= self.end or self.b[nxt] in WS or self.b[nxt] in DELIM

    def skip(self):
        """Whitespace and comments; stops at %%EOF, which is a marker."""
        while self.p < self.end:
            c = self.b[self.p]
            if c in WS:
                self.p += 1
            elif c == 0x25:
                if self.b[self.p:self.p + 5] == b"%%EOF":
                    return
                while self.p < self.end and self.b[self.p] not in b"\r\n":
                    self.p += 1
            else:
                return

    def int(self):
        s = self.p
        while self.p < self.end and 0x30 <= self.b[self.p] <= 0x39:
            self.p += 1
        if s == self.p:
            raise Unreadable("expected a number")
        return int(self.b[s:self.p])

    def keyword(self, kw):
        self.skip()
        if not self.at(kw):
            raise Unreadable("expected " + kw.decode())
        self.p += len(kw)

    def literal(self):
        out, depth = bytearray(), 1
        self.p += 1
        esc = {ord("n"): 10, ord("r"): 13, ord("t"): 9, ord("b"): 8, ord("f"): 12}
        while True:
            if self.p >= self.end:
                raise Unreadable("open string")
            c = self.b[self.p]
            self.p += 1
            if c == 0x5C:
                d = self.b[self.p]
                self.p += 1
                if d in esc:
                    out.append(esc[d])
                elif 0x30 <= d <= 0x37:
                    n = d - 0x30
                    for _ in range(2):
                        if 0x30 <= self.b[self.p] <= 0x37:
                            n = n * 8 + self.b[self.p] - 0x30
                            self.p += 1
                    out.append(n & 0xFF)
                elif d == 0x0D:
                    if self.b[self.p] == 0x0A:
                        self.p += 1
                elif d != 0x0A:
                    out.append(d)
            elif c == 0x28:
                depth += 1
                out.append(c)
            elif c == 0x29:
                depth -= 1
                if depth == 0:
                    return HexOrText(out)
                out.append(c)
            elif c == 0x0D:
                if self.b[self.p] == 0x0A:
                    self.p += 1
                out.append(0x0A)
            else:
                out.append(c)

    def value(self, depth=0):
        if depth > 32:
            raise Unreadable("nested too deep")
        self.skip()
        if self.p >= self.end:
            raise Unreadable("unexpected end")
        b, c = self.b, self.b[self.p]
        if b[self.p:self.p + 2] == b"<<":
            self.p += 2
            d = {}
            while True:
                self.skip()
                if b[self.p:self.p + 2] == b">>":
                    self.p += 2
                    return d
                key = self.value(depth + 1)
                if not isinstance(key, Name):
                    raise Unreadable("dict key")
                if key in d:
                    raise Unreadable("duplicate dict key")
                d[key] = self.value(depth + 1)
        if c == 0x5B:
            self.p += 1
            arr = []
            while True:
                self.skip()
                if b[self.p] == 0x5D:
                    self.p += 1
                    return arr
                arr.append(self.value(depth + 1))
        if c == 0x28:
            return self.literal()
        if c == 0x3C:
            close = b.find(b">", self.p)
            if close < 0 or close >= self.end:
                raise Unreadable("open hex string")
            h = re.sub(rb"\s", b"", b[self.p + 1:close])
            self.p = close + 1
            if len(h) % 2:
                h += b"0"
            try:
                return HexOrText(bytes.fromhex(h.decode("latin-1")))
            except ValueError:
                raise Unreadable("hex string")
        if c == 0x2F:
            self.p += 1
            s = self.p
            while self.p < self.end and b[self.p] not in WS and b[self.p] not in DELIM:
                self.p += 1
            raw = b[s:self.p].decode("latin-1")
            return Name(re.sub(r"#([0-9a-fA-F]{2})", lambda m: chr(int(m.group(1), 16)), raw))
        if c in b"0123456789+-.":
            s = self.p
            self.p += 1
            while self.p < self.end and (0x30 <= b[self.p] <= 0x39 or b[self.p] == 0x2E):
                self.p += 1
            text = b[s:self.p].decode("latin-1")
            if text.isdigit():
                back = self.p
                self.skip()
                if self.p < self.end and 0x30 <= b[self.p] <= 0x39:
                    gen = self.int()
                    self.skip()
                    if self.at(b"R"):
                        self.p += 1
                        self.refs.add(int(text))
                        return Ref((int(text), gen))
                self.p = back
                return int(text)
            try:
                return float(text)
            except ValueError:
                raise Unreadable("bad number")
        for kw, v in ((b"true", True), (b"false", False), (b"null", None)):
            if self.at(kw):
                self.p += len(kw)
                return v
        raise Unreadable("unknown token")


def inflate(raw, budget, limit=MAX_STREAM):
    d = zlib.decompressobj()
    try:
        out = d.decompress(raw, limit + 1)
    except zlib.error:
        raise Unreadable("stream does not inflate")
    if len(out) > limit:
        raise Unreadable("stream inflates past the limit")
    budget[0] += len(out)
    if budget[0] > MAX_TOTAL:
        raise Unreadable("streams inflate past the limit")
    return out


def decoded(stream, budget, limit=MAX_STREAM):
    f = stream.d.get("Filter")
    if "DecodeParms" in stream.d:
        raise Unreadable("decode parameters")
    if f is None:
        return stream.raw
    if f == "FlateDecode":
        return inflate(stream.raw, budget, limit)
    raise Unreadable("filter")


# ---------------------------------------------------------------------------
# The file: one revision, every object where the cross-reference says (F14, F24)
# ---------------------------------------------------------------------------

RESAVED = "resaved"


def read_file(buf):
    """Returns (objects {num: value}, trailer, problem). problem: None, or a
    (verdict, reason) tuple for a file that is not the one the app wrote.
    problem is RESAVED for a file Apple's PDF software saved again (Preview, iOS): one
    clean classic cross-reference table, with the app's old cross-reference stream and
    object streams copied along as dead objects. A classic table cannot point into an
    object stream, so no viewer opens them. When nothing refers to them they are left
    out here too, and every other check applies unchanged to the rest."""
    if not buf.startswith(b"%PDF-"):
        raise NotACertificate("not a PDF")
    r = Reader(buf)
    top, tables, startxrefs = [], [], []
    trailers = eofs = 0
    while True:
        r.skip()
        if r.p >= len(buf):
            break
        if buf[r.p:r.p + 5] == b"%%EOF":
            r.p += 5
            eofs += 1
            continue
        if r.at(b"xref"):
            offset = r.p
            r.p += 4
            entries = {}
            while True:
                r.skip()
                if r.at(b"trailer"):
                    break
                first = r.int()
                r.skip()
                count = r.int()
                for i in range(count):
                    r.skip()
                    off = r.int()
                    r.skip()
                    gen = r.int()
                    r.skip()
                    kind = buf[r.p:r.p + 1]
                    r.p += 1
                    if kind not in (b"n", b"f") or first + i in entries:
                        raise Unreadable("xref entry")
                    entries[first + i] = (kind, off, gen)
            r.keyword(b"trailer")
            trailer = r.value()
            if not isinstance(trailer, dict):
                raise Unreadable("trailer")
            trailers += 1
            tables.append((offset, entries, trailer))
            continue
        if r.at(b"startxref"):
            r.p += 9
            r.skip()
            startxrefs.append(r.int())
            continue
        if not (0x30 <= buf[r.p] <= 0x39):
            raise Unreadable("unexpected bytes between objects")
        offset = r.p
        num = r.int()
        r.skip()
        gen = r.int()
        r.keyword(b"obj")
        val = r.value()
        r.skip()
        if r.at(b"stream"):
            if not isinstance(val, dict):
                raise Unreadable("stream without a dictionary")
            r.p += 6
            # CRLF or LF only (PDF 7.3.8.1): after a lone CR the first data byte is
            # ambiguous and readers could hash different bytes (2026-10-27).
            if buf[r.p:r.p + 2] == b"\r\n":
                r.p += 2
            elif buf[r.p:r.p + 1] == b"\n":
                r.p += 1
            else:
                raise Unreadable("stream keyword")
            length = val.get("Length")
            if not isinstance(length, int) or isinstance(length, bool) or length < 0:
                raise Unreadable("stream length is not direct")
            if r.p + length > len(buf):
                raise Unreadable("stream runs past the file")
            val = Stream(val, buf[r.p:r.p + length])
            r.p += length
            r.keyword(b"endstream")
        r.keyword(b"endobj")
        top.append((num, gen, offset, val))

    budget = [0]
    objects, duplicate, duplicate_packed = {}, False, False
    xref_streams, obj_streams = [], []
    for num, gen, offset, val in top:
        if num in objects:
            duplicate = True
        objects[num] = val
        if isinstance(val, Stream):
            t = val.d.get("Type")
            if t is not None and not isinstance(t, Name):
                raise Unreadable("indirect /Type")
            if t == "XRef":
                xref_streams.append((num, offset, val))
            elif t == "ObjStm":
                obj_streams.append((num, val))
            elif val.d.get("Subtype") != "Image" and t != "EmbeddedFile":
                f = val.d.get("Filter")
                if f is not None and f != "FlateDecode":
                    raise Unreadable("filter")
                if f == "FlateDecode":
                    inflate(val.raw, budget)

    # What the top-level objects say, before anything packed is laid over it.
    live = dict(objects)
    packed = {}
    for snum, s in obj_streams:
        body = decoded(s, budget)
        n, first = s.d.get("N"), s.d.get("First")
        if not isinstance(n, int) or not isinstance(first, int) or n < 0 or first > len(body):
            raise Unreadable("object stream header")
        h = Reader(body, 0, first)
        heads = []
        for i in range(n):
            h.skip()
            num = h.int()
            h.skip()
            heads.append((num, h.int()))
        for i, (num, off) in enumerate(heads):
            if num in objects or num in packed:
                duplicate_packed = True
            packed[num] = (snum, i)
            objects[num] = Reader(body, first + off).value()

    sections = len(tables) + len(xref_streams)
    trailer = tables[0][2] if tables else (xref_streams[0][2].d if xref_streams else None)
    if not sections or not startxrefs or not eofs:
        raise Unreadable("no cross-reference")
    leftovers = [(num, s.d) for num, _, s in xref_streams] + [(num, s.d) for num, s in obj_streams]
    resaved = (len(tables) == 1 and len(xref_streams) == 1
               and not any(num in r.refs or "Prev" in d or "XRefStm" in d or "Encrypt" in d for num, d in leftovers))
    if ((sections > 1 and not resaved) or trailers > (1 if tables else 0) or len(startxrefs) > 1 or eofs > 1
            or "Prev" in trailer or "XRefStm" in trailer):
        return objects, trailer, ("UNCHECKED", "edited_after_issue")
    if "Encrypt" in trailer:
        raise Unreadable("encrypted")
    altered = ("TAMPERED_CERTIFICATE", "file_structure")
    if duplicate or (duplicate_packed and not resaved):
        return objects, trailer, altered

    listed = {}
    if tables:
        offset, entries, _ = tables[0]
        if startxrefs[0] != offset:
            return objects, trailer, altered
        for num, (kind, off, gen) in entries.items():
            if kind == b"n":
                listed[num] = ("at", off, gen)
    else:
        _, offset, xs = xref_streams[0]
        if startxrefs[0] != offset:
            return objects, trailer, altered
        body = decoded(xs, budget)
        w, size = xs.d.get("W"), xs.d.get("Size")
        if not (isinstance(w, list) and len(w) == 3 and all(isinstance(v, int) and 0 <= v <= 8 for v in w) and isinstance(size, int)):
            raise Unreadable("xref stream header")
        index = xs.d.get("Index", [0, size])
        if not (isinstance(index, list) and len(index) % 2 == 0 and all(isinstance(v, int) for v in index)):
            raise Unreadable("xref stream index")
        row_len, row = sum(w), 0
        field = lambda at, n: int.from_bytes(body[at:at + n], "big") if n else 0
        for k in range(0, len(index), 2):
            for i in range(index[k + 1]):
                at = row * row_len
                row += 1
                if at + row_len > len(body):
                    raise Unreadable("xref stream too short")
                kind = field(at, w[0]) if w[0] else 1
                a, b = field(at + w[0], w[1]), field(at + w[0] + w[1], w[2])
                num = index[k] + i
                if num in listed:
                    return objects, trailer, altered
                if kind == 1:
                    listed[num] = ("at", a, b)
                elif kind == 2:
                    listed[num] = ("in", a, b)

    by_num = {num: (gen, offset) for num, gen, offset, _ in top}
    for num, e in listed.items():
        if e[0] == "in":
            if packed.get(num) != (e[1], e[2]):
                return objects, trailer, altered
        elif by_num.get(num) != (e[2], e[1]):
            return objects, trailer, altered
    xref_num = xref_streams[0][0] if xref_streams else None
    for num, gen, offset, _ in top:
        if num == xref_num and num not in listed:
            continue
        if listed.get(num) != ("at", offset, gen):
            return objects, trailer, altered
    if resaved:
        for num, _ in leftovers:
            del live[num]
        return live, trailer, RESAVED
    for num in packed:
        if num not in listed or listed[num][0] != "in":
            return objects, trailer, altered
    return objects, trailer, None


# ---------------------------------------------------------------------------
# What each page draws (VERIFICATION_RULES.md §3)
# ---------------------------------------------------------------------------

class Doc:
    def __init__(self, objects, trailer):
        self.objects, self.trailer = objects, trailer

    def get(self, v, depth=0):
        while isinstance(v, Ref):
            depth += 1
            if depth > 32:
                raise Unreadable("reference loop")
            v = self.objects.get(v[0])
        return v

    def pages(self):
        out, seen = [], set()

        def visit(node_ref, inherited, depth):
            if depth > 32 or len(out) > 1000:
                raise Unreadable("page tree")
            node = self.get(node_ref)
            if not isinstance(node, dict) or id(node) in seen:
                raise Unreadable("page tree")
            seen.add(id(node))
            inh = dict(inherited)
            for k in ("Resources", "MediaBox", "CropBox", "Rotate"):
                if k in node:
                    inh[k] = node[k]
            if node.get("Type") == "Pages":
                for kid in self.get(node.get("Kids")) or []:
                    visit(kid, inh, depth + 1)
            elif node.get("Type") == "Page":
                out.append((node, inh))
            else:
                raise Unreadable("page tree")

        root = self.get(self.trailer.get("Root"))
        if not isinstance(root, dict):
            raise Unreadable("no catalog")
        visit(root.get("Pages"), {}, 0)
        return root, out


def text_of(v):
    if not isinstance(v, bytes):
        return ""
    if v.startswith(b"\xfe\xff"):
        return v[2:].decode("utf-16-be", errors="replace")
    if v.startswith(b"\xef\xbb\xbf"):
        return v[3:].decode("utf-8", errors="replace")
    return v.decode("latin-1")


def tokenize(text):
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if c in " \n\r\t\f\0":
            i += 1
        elif c == "%":
            while i < n and text[i] not in "\r\n":
                i += 1
        elif c == "(":
            depth = 0
            while True:
                if text[i] == "\\":
                    i += 1
                elif text[i] == "(":
                    depth += 1
                elif text[i] == ")":
                    depth -= 1
                i += 1
                if i >= n or depth <= 0:
                    break
            out.append("(str)")
        elif c == "<" and text[i + 1:i + 2] != "<":
            while i < n and text[i] != ">":
                i += 1
            i += 1
            out.append("(hex)")
        elif text[i:i + 2] in ("<<", ">>"):
            out.append(text[i:i + 2])
            i += 2
        elif c in "[]{}":
            out.append(c)
            i += 1
        else:
            j = i + 1
            while j < n and text[j] not in " \n\r\t\f\0()<>[]{}/%":
                j += 1
            out.append(text[i:j])
            i = j
    return out


NUM = re.compile(r"^[+-]?(\d+\.?\d*|\.\d+)$")


def mul(m, k):
    return [m[0] * k[0] + m[1] * k[2], m[0] * k[1] + m[1] * k[3],
            m[2] * k[0] + m[3] * k[2], m[2] * k[1] + m[3] * k[3],
            m[4] * k[0] + m[5] * k[2] + k[4], m[4] * k[1] + m[5] * k[3] + k[5]]


def box(m):
    xs = [m[4], m[4] + m[0], m[4] + m[2], m[4] + m[0] + m[2]]
    ys = [m[5], m[5] + m[1], m[5] + m[3], m[5] + m[1] + m[3]]
    return min(xs), min(ys), max(xs), max(ys)


def overlap(a, b):
    return max(0, min(a[2], b[2]) - max(a[0], b[0])) * max(0, min(a[3], b[3]) - max(a[1], b[1]))


def within(a, b, tol=1):
    return a[0] >= b[0] - tol and a[1] >= b[1] - tol and a[2] <= b[2] + tol and a[3] <= b[3] + tol


def rect(v):
    if not (isinstance(v, list) and len(v) == 4 and all(isinstance(x, (int, float)) for x in v)):
        raise Unreadable("rectangle")
    return min(v[0], v[2]), min(v[1], v[3]), max(v[0], v[2]), max(v[1], v[3])


def jpeg_size(b):
    if len(b) < 4 or b[0] != 0xFF or b[1] != 0xD8:
        return None
    i = 2
    while i + 9 < len(b):
        if b[i] != 0xFF:
            return None
        m = b[i + 1]
        if m == 0xFF:
            i += 1
            continue
        if m == 0x01 or 0xD0 <= m <= 0xD7:
            i += 2
            continue
        if 0xC0 <= m <= 0xCF and m not in (0xC4, 0xC8, 0xCC):
            return int.from_bytes(b[i + 7:i + 9], "big"), int.from_bytes(b[i + 5:i + 7], "big")
        i += 2 + int.from_bytes(b[i + 2:i + 4], "big")
    return None


def field_name(doc, annot):
    parts, node = [], annot
    for _ in range(10):
        if not isinstance(node, dict):
            break
        if "T" in node:
            parts.insert(0, text_of(doc.get(node["T"])))
        node = doc.get(node.get("Parent"))
    return ".".join(parts)


def check_page(doc, page, inh, n):
    """Returns (photo JPEG bytes or None, problem or None)."""
    tampered = lambda code: (None, ("TAMPERED_CERTIFICATE", code))
    if "AA" in page:
        return tampered("script")
    media = rect(doc.get(inh.get("MediaBox")))
    crop = rect(doc.get(inh.get("CropBox"))) if "CropBox" in inh else media
    visible = (max(media[0], crop[0]), max(media[1], crop[1]), min(media[2], crop[2]), min(media[3], crop[3]))

    resources = doc.get(inh.get("Resources")) or {}
    if not isinstance(resources, dict):
        return tampered("resources")
    if any(k not in RESOURCE_KEYS for k in resources):
        return tampered("resources")
    fonts = doc.get(resources.get("Font"))
    if fonts is not None:
        if not isinstance(fonts, dict):
            return tampered("font")
        for ref in fonts.values():
            font = doc.get(ref)
            if not isinstance(font, dict) or font.get("Subtype") != "Type1":
                return tampered("font")
    xobjects = doc.get(resources.get("XObject")) or {}

    try:
        contents = doc.get(page.get("Contents"))
        streams = [doc.get(s) for s in contents] if isinstance(contents, list) else ([contents] if contents is not None else [])
        parts, total = [], 0
        for s in streams:
            if not isinstance(s, Stream):
                raise Unreadable("content")
            f = s.d.get("Filter")
            if f is None:
                data = s.raw
            elif f == "FlateDecode":
                data = inflate(s.raw, [0], MAX_CONTENT)
            else:
                raise Unreadable("content filter")
            total += len(data)
            if total > MAX_CONTENT:
                raise Unreadable("content too large")
            parts.append(data.decode("latin-1"))
        toks = tokenize("\n".join(parts))
    except (Unreadable, IndexError):
        return tampered("content_unreadable")

    ctm, stack, photos, others = [1, 0, 0, 1, 0, 0], [], [], []
    for i, t in enumerate(toks):
        if t in FORBIDDEN_OPS:
            return tampered("operator_" + t)
        if t == "q":
            stack.append(ctm)
        elif t == "Q":
            if not stack:
                return tampered("bad_content")
            ctm = stack.pop()
        elif t == "cm":
            args = toks[max(0, i - 6):i]
            if len(args) != 6 or not all(NUM.match(a) for a in args):
                return tampered("bad_content")
            ctm = mul([float(a) for a in args], ctm)
        elif t == "Do":
            name = toks[i - 1] if i else ""
            xo = doc.get(xobjects.get(name[1:])) if name.startswith("/") and isinstance(xobjects, dict) else None
            if not isinstance(xo, Stream):
                return tampered("bad_content")
            if xo.d.get("Subtype") != "Image":
                return tampered("drawn_form")
            f = xo.d.get("Filter")
            is_jpeg = f == "DCTDecode" or (isinstance(f, list) and "DCTDecode" in f)
            (photos if is_jpeg else others).append((xo, ctm))

    if len(photos) > 1:
        return tampered("second_photo")
    if len(others) > MAX_OTHER_IMAGES:
        return tampered("extra_image")
    for _, m in others:
        b = box(m)
        if b[2] - b[0] > MAX_OTHER_SIDE or b[3] - b[1] > MAX_OTHER_SIDE:
            return tampered("extra_image")

    photo = None
    if photos:
        xo, m = photos[0]
        d = xo.d
        if any(k not in PHOTO_KEYS for k in d) or d.get("Filter") != "DCTDecode":
            return tampered("photo_settings")
        if d.get("ColorSpace") not in ("DeviceRGB", "DeviceGray") or d.get("BitsPerComponent") != 8:
            return tampered("photo_settings")
        w, h = d.get("Width"), d.get("Height")
        if jpeg_size(xo.raw) != (w, h) or not w or not h:
            return tampered("photo_settings")
        if m[1] != 0 or m[2] != 0 or m[0] <= 0 or m[3] <= 0:
            return tampered("photo_transformed")
        if abs(m[0] / m[3] - w / h) / (w / h) > 0.02:
            return tampered("photo_transformed")
        r = box(m)
        if not within(r, visible):
            return tampered("photo_transformed")
        if max(r[2] - r[0], r[3] - r[1]) < MIN_PHOTO_SIDE:
            return tampered("photo_size")
        for _, om in others:
            if overlap(box(om), r) > 1:
                return tampered("image_over_photo")
        photo = xo.raw

    for ref in doc.get(page.get("Annots")) or []:
        a = doc.get(ref)
        if not isinstance(a, dict):
            return None, ("UNCHECKED", "edited_after_issue")
        if a.get("Subtype") == "Link" and "AP" not in a:
            continue
        rr = doc.get(a.get("Rect"))
        off_page = isinstance(rr, list) and overlap(rect(rr), visible) == 0
        if a.get("Subtype") == "Widget" and off_page and field_name(doc, a) in RECORD_FIELDS:
            continue
        return None, ("UNCHECKED", "edited_after_issue")
    return photo, None


def page_content(doc, page):
    """The page's decoded content streams, joined by newline (bytes)."""
    contents = doc.get(page.get("Contents"))
    streams = [doc.get(x) for x in contents] if isinstance(contents, list) else ([contents] if contents is not None else [])
    parts, total = [], 0
    for st in streams:
        if not isinstance(st, Stream):
            raise Unreadable("content")
        f = st.d.get("Filter")
        if f is None:
            data = st.raw
        elif f == "FlateDecode":
            data = inflate(st.raw, [0], MAX_CONTENT)
        else:
            raise Unreadable("content filter")
        total += len(data)
        if total > MAX_CONTENT:
            raise Unreadable("content too large")
        parts.append(data)
    return b"\n".join(parts)


LOGO_KEYS = {"Type", "Subtype", "Width", "Height", "ColorSpace", "BitsPerComponent", "Filter", "Length"}
LOGO_MAX_PX, LOGO_MAX_BYTES, LOGO_MAX_W, LOGO_MAX_H, LOGO_TOP_GAP, LOGO_BAND = 1024, 256 * 1024, 140, 56, 60, 160


def _logo_bad(st):
    """The sender's logo (3.1 rule 2a), judged from its dictionary alone, never decoded:
    a direct-length DCT JPEG, DeviceRGB or DeviceGray, 8 bits, 1..1024 px a side, at most
    256 KB stored, no other key. Values are read as written: a reference is refused."""
    if not isinstance(st, Stream):
        return True
    d = st.d
    if any(k not in LOGO_KEYS for k in d):
        return True
    if "Type" in d and not (isinstance(d["Type"], Name) and d["Type"] == "XObject"):
        return True
    if not (isinstance(d.get("Subtype"), Name) and d["Subtype"] == "Image"):
        return True
    if not (isinstance(d.get("Filter"), Name) and d["Filter"] == "DCTDecode"):
        return True
    if not (isinstance(d.get("ColorSpace"), Name) and d["ColorSpace"] in ("DeviceRGB", "DeviceGray")):
        return True
    is_int = lambda v: isinstance(v, int) and not isinstance(v, bool)
    if not (is_int(d.get("BitsPerComponent")) and d["BitsPerComponent"] == 8):
        return True
    for k in ("Width", "Height"):
        if not (is_int(d.get(k)) and 1 <= d[k] <= LOGO_MAX_PX):
            return True
    if not is_int(d.get("Length")):
        return True
    return len(st.raw) > LOGO_MAX_BYTES


def check_report_page(doc, page, inh, n):
    """A REPORT page (VERIFICATION_RULES.md 3.1): the author's statements in front of the
    proof pages, never verified. No XObject entries (no images, no forms) except the
    sender's logo on the first report page (rule 2a: drawn first, as
    `q a 0 0 d e f cm /Name Do Q`, inside the letterhead band of its own MediaBox at 0 0),
    no inline images, standard Type 1 fonts only (no embedded font program), the
    proof-page forbidden operators, links without an appearance only. Returns a problem
    or None."""
    if "AA" in page:
        return ("TAMPERED_CERTIFICATE", "script")
    resources = doc.get(inh.get("Resources")) or {}
    if not isinstance(resources, dict) or any(k not in REPORT_RESOURCE_KEYS for k in resources):
        return ("TAMPERED_CERTIFICATE", "report_page_resources")
    logo = None
    if "XObject" in resources:
        xo = doc.get(resources.get("XObject"))
        if not isinstance(xo, dict):
            return ("TAMPERED_CERTIFICATE", "report_page_xobject")
        if len(xo) > 0:
            if n != 1 or len(xo) != 1:
                return ("TAMPERED_CERTIFICATE", "report_page_xobject")
            logo = next(iter(xo))
            if _logo_bad(doc.get(xo[logo])):
                return ("TAMPERED_CERTIFICATE", "report_logo")
    fonts = doc.get(resources.get("Font"))
    if fonts is not None:
        if not isinstance(fonts, dict):
            return ("TAMPERED_CERTIFICATE", "report_page_resources")
        for ref in fonts.values():
            font = doc.get(ref)
            if not isinstance(font, dict) or font.get("Subtype") != "Type1" or "FontDescriptor" in font:
                return ("TAMPERED_CERTIFICATE", "report_page_font")
    try:
        toks = tokenize(page_content(doc, page).decode("latin-1"))
    except (Unreadable, IndexError):
        return ("TAMPERED_CERTIFICATE", "content_unreadable")
    if logo is not None:
        h = toks[:11]
        nums = [float(t) if NUM.match(t) else None for t in h[1:7]] if len(h) == 11 else [None]
        if (len(h) != 11 or h[0] != "q" or h[7] != "cm" or h[8] != "/" + logo or h[9] != "Do" or h[10] != "Q"
                or any(x is None for x in nums)):
            return ("TAMPERED_CERTIFICATE", "report_logo_placement")
        a, b, c, d, e, f = nums
        mb = doc.get(inh.get("MediaBox"))
        if not (isinstance(mb, list) and len(mb) == 4 and all(isinstance(x, (int, float)) for x in mb)):
            return ("TAMPERED_CERTIFICATE", "report_logo_placement")
        width, height = mb[2] - mb[0], mb[3] - mb[1]
        if (b != 0 or c != 0 or not a > 0 or not d > 0 or mb[0] != 0 or mb[1] != 0
                or a > LOGO_MAX_W or d > LOGO_MAX_H or e < 0 or e + a > width / 2
                or f + d > height - LOGO_TOP_GAP or f < height - LOGO_BAND):
            return ("TAMPERED_CERTIFICATE", "report_logo_placement")
        toks = toks[11:]
    for t in toks:
        if t in FORBIDDEN_OPS or t == "Do":
            return ("TAMPERED_CERTIFICATE", "report_page_operator_" + t)
    for ref in doc.get(page.get("Annots")) or []:
        a = doc.get(ref)
        if not isinstance(a, dict):
            return ("UNCHECKED", "edited_after_issue")
        if a.get("Subtype") == "Link" and "AP" not in a:
            continue
        return ("UNCHECKED", "edited_after_issue")
    return None


def _pdf_name(v):
    return "/" + v if isinstance(v, Name) else ("" if v is None else "?")


def _f2(x):
    """Two decimals exactly as JavaScript's Number.prototype.toFixed(2), which the app
    and the website use: the exact binary value of |x| rounded half up, then the sign
    (so -0.001 prints -0.00), and -0 prints 0.00. Python's own format rounds a tie to
    even, so 519.125 would print 519.12 here and 519.13 there, and a genuine report
    would read altered."""
    x = float(x)
    if x == 0:
        return "0.00"
    q = Decimal(abs(x)).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
    return ("-" if x < 0 else "") + format(q, "f")


def _box(v):
    if not (isinstance(v, list) and len(v) == 4 and all(isinstance(x, (int, float)) for x in v)):
        raise Unreadable("box")
    return ",".join(_f2(x) for x in (v[0], v[1], v[2] - v[0], v[3] - v[1]))


def report_pages_hash(doc, pages):
    """What the report pages draw, as one SHA-256 (the same recipe as the app and the
    website): per page, sha256(decoded content) | fonts name=Subtype/BaseFont/Encoding
    sorted | MediaBox | CropBox (x,y,w,h, two decimals) | rotation | links (subtype and
    Rect, two decimals), and a 7th part, images, ONLY when the page holds XObjects (the
    logo, rule 2a), so every report signed before the logo keeps its hash. Lines joined
    by newline. None when a page cannot be read."""
    try:
        lines = []
        for line, (page, inh) in zip(_page_binding_lines(doc, pages), pages):
            images = _images_part(doc, inh)
            lines.append(line + "|" + images if images else line)
        return hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()
    except (Unreadable, TypeError, ValueError):
        return None


def _images_part(doc, inh):
    """Part 7: NAME=SHA-256 of each XObject's stored stream bytes, NAME without the
    slash, sorted by UTF-16 code unit, joined by commas; "" without XObjects."""
    resources = doc.get(inh.get("Resources")) or {}
    xo = doc.get(resources.get("XObject")) if isinstance(resources, dict) and "XObject" in resources else {}
    parts = []
    for name in sorted(xo or {}, key=lambda n: n.encode("utf-16-be", "surrogatepass")):
        st = doc.get(xo[name])
        if not isinstance(st, Stream):
            raise Unreadable("image")
        parts.append(f"{name}={hashlib.sha256(st.raw).hexdigest()}")
    return ",".join(parts)


def _page_binding_lines(doc, pages):
    """One line per page with the six parts above. Raises when a page cannot be read."""
    lines = []
    for page, inh in pages:
        content = hashlib.sha256(page_content(doc, page)).hexdigest()
        resources = doc.get(inh.get("Resources")) or {}
        fonts = []
        fd = doc.get(resources.get("Font")) if isinstance(resources, dict) else None
        if isinstance(fd, dict):
            for name, ref in fd.items():
                f = doc.get(ref)
                if not isinstance(f, dict):
                    raise Unreadable("font")
                fonts.append(f"{name}={_pdf_name(f.get('Subtype'))}/{_pdf_name(f.get('BaseFont'))}/{_pdf_name(f.get('Encoding'))}")
        fonts.sort()
        media = doc.get(inh.get("MediaBox"))
        crop = doc.get(inh.get("CropBox")) if "CropBox" in inh else media
        rot = doc.get(inh.get("Rotate")) if "Rotate" in inh else 0
        links = []
        for ref in doc.get(page.get("Annots")) or []:
            a = doc.get(ref)
            if not isinstance(a, dict):
                raise Unreadable("annot")
            r = doc.get(a.get("Rect"))
            nums = ",".join(_f2(x) for x in r) if isinstance(r, list) else ""
            links.append(f"{_pdf_name(a.get('Subtype'))}:{nums}")
        lines.append("|".join([content, ",".join(fonts), _box(media), _box(crop), str(int(rot)), ";".join(links)]))
    return lines


# secp256k1, verify only (Python stdlib, no library to trust)
_P = 2 ** 256 - 2 ** 32 - 977
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
      0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def _add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0] and (a[1] + b[1]) % _P == 0:
        return None
    if a == b:
        lam = 3 * a[0] * a[0] * pow(2 * a[1], -1, _P) % _P
    else:
        lam = (b[1] - a[1]) * pow(b[0] - a[0], -1, _P) % _P
    x = (lam * lam - a[0] - b[0]) % _P
    return (x, (lam * (a[0] - x) - a[1]) % _P)


def _mul(k, pt):
    out = None
    while k:
        if k & 1:
            out = _add(out, pt)
        pt = _add(pt, pt)
        k >>= 1
    return out


def secp256k1_verify(message, sig_hex, key_hex):
    """Compact r||s over SHA-256(message), key 04+X+Y, low-s only (as the app's library)."""
    try:
        r, s_ = int(sig_hex[:64], 16), int(sig_hex[64:], 16)
        q = (int(key_hex[2:66], 16), int(key_hex[66:], 16))
    except ValueError:
        return False
    if not (1 <= r < _N and 1 <= s_ <= _N // 2):
        return False
    if (q[1] * q[1] - q[0] ** 3 - 7) % _P:
        return False
    z = int.from_bytes(hashlib.sha256(message).digest(), "big")
    w = pow(s_, -1, _N)
    x = _add(_mul(z * w % _N, _G), _mul(r * w % _N, q))
    return x is not None and x[0] % _N == r


def check_report_part(embedded, page_count, page_problem, pages_hash, proofs):
    """The report part (VERIFICATION_RULES.md 3.1). Returns (info, None) or (None, code)."""
    rec_text, sig, key = embedded.get("record"), embedded.get("signature"), embedded.get("publicKey")
    if not all(isinstance(x, str) for x in (rec_text, sig, key)):
        return None, "record_shape"
    try:
        rec = json.loads(rec_text)
    except ValueError:
        return None, "record_unreadable"
    if not isinstance(rec, dict) or rec.get("format") != "captilo-report-v1":
        return None, "record_format"
    k = page_count - len(proofs)
    if not isinstance(rec.get("reportPages"), int) or k < 1 or k != rec.get("reportPages"):
        return None, "page_count"
    if page_problem:
        return None, "report_page"
    if not pages_hash or not isinstance(rec.get("reportPagesHash"), str) or rec["reportPagesHash"].lower() != pages_hash:
        return None, "pages_changed"
    sig, key = sig.lower(), key.lower()
    if not re.fullmatch(r"[0-9a-f]{128}", sig) or not re.fullmatch(r"04[0-9a-f]{128}", key):
        return None, "signature_shape"
    if not secp256k1_verify(rec_text.encode("utf-8"), sig, key):
        return None, "signature"
    for p in proofs:
        try:
            pkh = json.loads(p["metaCanon"]).get("publicKeyHash") if p["metaCanon"] else None
        except ValueError:
            pkh = None
        if not isinstance(pkh, str) or len(pkh) < 32 or key[:32] != pkh.lower()[:32]:
            return None, "other_key"
    listed = [ph for ph in (rec.get("photos") if isinstance(rec.get("photos"), list) else []) if isinstance(ph, dict) and ph.get("part") == rec.get("part")]
    if len(listed) != len(proofs):
        return None, "photo_list"
    for ph, p in zip(listed, proofs):
        if not p["pictureHash"] or not isinstance(ph.get("pictureHash"), str) or ph["pictureHash"].lower() != p["pictureHash"]:
            return None, "photo_list"
    fields = {i: v for i, v in (rec.get("fields") or {}).items() if isinstance(v, str)} if isinstance(rec.get("fields"), dict) else {}
    signers = [v["name"] for v in (rec.get("signatures") or {}).values() if isinstance(v, dict) and isinstance(v.get("name"), str)] if isinstance(rec.get("signatures"), dict) else []
    # The sender as signed (2026-10-27): the author's entry, never a checked identity.
    def s120(v):
        return v.strip()[:120] if isinstance(v, str) else ""
    sd = rec.get("sender") if isinstance(rec.get("sender"), dict) else None
    sender = None
    if sd and s120(sd.get("name")):
        sender = [x for x in (
            s120(sd.get("name")), s120(sd.get("contact")), s120(sd.get("street")),
            ", ".join(x for x in (s120(sd.get("city")), s120(sd.get("country"))) if x),
            " · ".join(x for x in (s120(sd.get("phone")), s120(sd.get("email")), s120(sd.get("web"))) if x),
        ) if x]
    template = rec.get("template") if isinstance(rec.get("template"), dict) else {}
    return {"pages": k, "reportId": rec.get("reportId", ""), "part": rec.get("part", 1), "parts": rec.get("parts", 1),
            "templateId": template.get("id", "") if isinstance(template.get("id"), str) else "",
            "fields": fields, "signers": signers, "sender": sender}, None


def document_problem(doc, root):
    if "OCProperties" in root:
        return ("TAMPERED_CERTIFICATE", "layers")
    if "OpenAction" in root or "AA" in root:
        return ("TAMPERED_CERTIFICATE", "script")
    names = doc.get(root.get("Names"))
    if isinstance(names, dict) and "JavaScript" in names:
        return ("TAMPERED_CERTIFICATE", "script")
    return None


def form_fields(doc, root):
    """Every form field's text value, by full name."""
    form = doc.get(root.get("AcroForm"))
    fields = {}

    def visit(ref, prefix, depth):
        f = doc.get(ref)
        if depth > 10 or not isinstance(f, dict):
            return
        name = prefix + ("." if prefix and "T" in f else "") + (text_of(doc.get(f["T"])) if "T" in f else "")
        if "V" in f:
            fields[name] = text_of(doc.get(f["V"]))
        for kid in doc.get(f.get("Kids")) or []:
            visit(kid, name, depth + 1)

    for ref in (doc.get(form.get("Fields")) if isinstance(form, dict) else None) or []:
        visit(ref, "", 0)
    return fields


def report_record(fields):
    """The signed report record (report certificates), or None when absent."""
    text = fields.get(REPORT_FIELD)
    if text is None:
        return None
    a = text.find(REPORT_START)
    b = text.find(REPORT_END, a + len(REPORT_START)) if a >= 0 else -1
    try:
        d = json.loads(text[a + len(REPORT_START):b]) if b >= 0 else None
    except ValueError:
        d = None
    if not isinstance(d, dict) or d.get("v") != 1:
        raise NotACertificate("The report's embedded record could not be read.")
    return d


def embedded_record(doc, root, fields=None):
    """The Captilo record from its form field only (never a search of the file)."""
    if fields is None:
        fields = form_fields(doc, root)
    for kind, name, start, end in FORMATS:
        text = fields.get(name, "")
        a = text.find(start)
        b = text.find(end, a + len(start)) if a >= 0 else -1
        if b < 0:
            continue
        try:
            return kind, json.loads(text[a + len(start):b])
        except ValueError:
            raise NotACertificate("The certificate's embedded record could not be read.")
    raise NotACertificate("This PDF is not a Captilo certificate.")


# ---------------------------------------------------------------------------
# The eIDAS timestamp token (VERIFICATION_RULES.md 8)
#
# A certificate may carry, per proof, the RFC 3161 timestamp token Captilo's server got
# from a qualified timestamp service, as "tst": {"f": "rfc3161", "t": <base64 DER>} beside
# metaCanon. The token never changes the Sonic verdict above: it gives a second, separate
# result per proof, and only for a proof the chain VERIFIED.
#
# Everything here runs offline. No address in the token or its certificates is ever
# opened: no certificate download (AIA), no revocation list (CRL), no OCSP, no call to the
# timestamp service. The service is recognised only by the list below. The DER reader, RSA
# (by pow) and ECDSA (P-256, P-384) are written out here with the standard library, so
# nothing in the check comes from a library you would have to trust.
# ---------------------------------------------------------------------------

# The timestamp services Captilo uses (VERIFICATION_RULES.md 8.2). The same values as the
# app's and captilo.app's own copies. Entries are never removed, only ended.
TSA_LIST = [
    {
        "name": "APED (Greece)",
        # "APED Qualified Timestamping Issuing CA", the CA that issues the certificates of
        # APED's signing units. On the Greek trusted list (https://www.eett.gr/tsl/EL-TSL.xml,
        # read 2026-12-04) as TSA/QTST, granted since 2021-10-29T13:00:09Z, with exactly this
        # certificate as its service certificate.
        "anchorSha256": "617df207c51979d14eb35e05afe7530c3002909cf1fd333f70ffc189df1bc662",
        "anchorCert": (
        "MIIHZzCCBU+gAwIBAgIQKJAUIa6Xt9R8TMTrYOoFlzANBgkqhkiG9w0BAQsFADA6MQswCQYDVQQGEwJHUjENMAsGA1UEChME"
        "QVBFRDEcMBoGA1UEAxMTQVBFRCBHbG9iYWwgUm9vdCBDQTAeFw0yMDExMjMwMDAwMDBaFw0zMDExMjMyMzU5NTlaMIGWMQsw"
        "CQYDVQQGEwJHUjEVMBMGA1UEYRMMUlQ6RUwtMDctOTAxMT8wPQYDVQQKEzZIRUxMRU5JQyBQVUJMSUMgQURNSU5JU1RSQVRJ"
        "T04gQ0VSVElGSUNBVElPTiBBVVRIT1JJVFkxLzAtBgNVBAMTJkFQRUQgUXVhbGlmaWVkIFRpbWVzdGFtcGluZyBJc3N1aW5n"
        "IENBMIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEA+99D1WspEBYg2B27QHjAs90y8zffNA4s6IKoHYVmo06maAfQ"
        "VP7r02qtT5/qvC+D51TNai8DuycOt6Cj6LhU7UfcRZB+XLoX7I6Si/ggYXDukYr+kBPy2VlgZLFBF7C4BgX/p7rLVTkfisTw"
        "cGUg0NcxWThIyIztacPpQhck5C4iLkb0FQcmjm/F6w9YkKSrgCPq/LbiJIJ/wgtZn+no18hcct4LCpsC7CHMY3fvVdTf216Z"
        "i4LgxQT8fOFt1tWHrkneDCxZJUvQOs02RcQOg1jdpDI6kfy0R6z3KeiksGe84WGnEJI4pc3xrOKZtNPrfPSLbIR+yy00IvPg"
        "M1PZb1CV0LxfEbcB9uPT4DqZSayakYgU96aMGqB7SNWg/B8AzTcaEAlNuTZj4cz3BGmz8LZ3im0+k1UffaMaPVBHIm6GOajZ"
        "4P9OkOoVK/ZkXVMpa6wP2IqvR+2CpCfraKfBscYWC7IuOnmrsVcfxZaZoEIpT0xEbp7R1Ekioh4ApzBGgvCI0ZemMjhegkQU"
        "MpP5v0J8ZPIiTjGzlhIL3BSRXS6lq1RrD3NMn9VF462gjtJPHILY3ZtH7+RP/sD7Lfm2LHVy47n0yPbmDO/tMLR+8GhNbOuQ"
        "abmKQu6+IvwoJumBc+dUVjk2iCzo6n/Rmkz5wXrryPb8d/eH1B8GEbpsi4ECAwEAAaOCAgowggIGMCYGA1UdEQQfMB2kGzAZ"
        "MRcwFQYDVQQDEw5QUklWQVRFLTQwOTYtNDAdBgNVHQ4EFgQUT/+0DU5SkmYRZa1cy0fZYvVuON8wEgYDVR0TAQH/BAgwBgEB"
        "/wIBADBMBgNVHSAERTBDMDcGCiqCLACG2zECAQIwKTAnBggrBgEFBQcCARYbaHR0cHM6Ly9wa2kuYXBlZC5nb3YuZ3IvY3Bz"
        "MAgGBgQAj2cBATA3BgNVHR8EMDAuMCygKqAohiZodHRwOi8vY3JsLmFwZWQuZ292LmdyL2NhL0FQRURSb290LmNybDATBgNV"
        "HSUEDDAKBggrBgEFBQcDCDAOBgNVHQ8BAf8EBAMCAQYwQgYIKwYBBQUHAQEENjA0MDIGCCsGAQUFBzAChiZodHRwOi8vcGtp"
        "LmFwZWQuZ292LmdyL2NhL0FQRURSb290LmNydDCBlwYIKwYBBQUHAQMEgYowgYcwgYQGCCsGAQUFBwsCMHgGBwQAi+xJAQIw"
        "bYZraHR0cHM6Ly93d3cuZWV0dC5nci9vcGVuY21zL29wZW5jbXMvRUVUVF9FTi9FbGVjdHJvbmljX0NvbW11bmljYXRpb25z"
        "L0RpZ2l0YWxTaWduYXR1cmVzL0VzaWduUHJvdmlkZXJzLmh0bWwwHwYDVR0jBBgwFoAUwJFGyM9RHqv8J+o5HWfrDBfCdcUw"
        "DQYJKoZIhvcNAQELBQADggIBALHkn7wD12Kd/q24We9nvFePIgSjTyRgWBoT6szcu3V+K2RieJ5DxOlxdVB38NVD+cwBvKJZ"
        "GUztdgVdgBpYVBwz70m4WuQC7Bdsckn1oL1CkJb1DGRPeXerAVTcmqvZfn9nfJ2lTjKR1f7QQRo2HJeWcCoRYaH4vjGWY3nI"
        "xwPANj9GgPt33dht9/5w0IQokBnNa+gxDEo164UniLj87/tMmXPQ1d7N0DhS41LxW3pp8FR/fQCeN3z83MKU5dGwhRu1D85a"
        "C4/Ah53knh7f0bBFuJFJoPHMbOvchIIaqDHU971hwAAPQ32skxqYVXbp/RwMQUlrn96ZjwvGlxNu2OvJLqoUM2tfHJ2vrYR9"
        "sPb+fjlOCwziD3qhyeIgEkeeCDjuGOoNyi63oFPd6d45svNTX19xxE1BycCUjBQ2FQl5L7flav3/LD3GTdQcqZId+nPqS83t"
        "+/Z57vkcgX8yOwFe3y5l3mxHRJE3JBGkX61WTvJOX9abONMs2EgoGibsIC+KMd+DldsyZapok561IqyGFNXlQ5UsD6i+F3Ra"
        "QRIUVuU3Xm+oRaxqRnR03nEEXQJPLn2ND0xgnMSiG9FxmPpUEeZ7DsihlhnX4FyKjWkBH15bv8ssCATkQ8tk1O+MuYJWMzOj"
        "y6iWCCK5mvPYPD8LFG+Lw8LvGoWnk+xdG+qf"
        ),
        "qualifiedFrom": "2021-10-29T13:00:09Z",
        "qualifiedUntil": None,
        "usedFrom": "2025-01-01T00:00:00Z",
        "usedUntil": None,
    },
]
MAX_TST_BASE64 = 65536

OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
OID_TSTINFO = "1.2.840.113549.1.9.16.1.4"
OID_CONTENT_TYPE = "1.2.840.113549.1.9.3"
OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
OID_SIGNING_CERT = "1.2.840.113549.1.9.16.2.12"       # ESS signingCertificate (SHA-1)
OID_SIGNING_CERT_V2 = "1.2.840.113549.1.9.16.2.47"    # ESS signingCertificateV2
OID_EKU = "2.5.29.37"
OID_BASIC_CONSTRAINTS = "2.5.29.19"
OID_SKI = "2.5.29.14"
OID_TIME_STAMPING = "1.3.6.1.5.5.7.3.8"
OID_QC_STATEMENTS = "1.3.6.1.5.5.7.1.3"
OID_QTST_STATEMENT = "0.4.0.19422.1.1"                # esi4-qtstStatement-1
OID_RSA = "1.2.840.113549.1.1.1"
OID_RSA_PSS = "1.2.840.113549.1.1.10"
OID_MGF1 = "1.2.840.113549.1.1.8"
OID_EC_KEY = "1.2.840.10045.2.1"
OID_SHA1 = "1.3.14.3.2.26"
HASHES = {"2.16.840.1.101.3.4.2.1": "sha256", "2.16.840.1.101.3.4.2.2": "sha384", "2.16.840.1.101.3.4.2.3": "sha512"}
RSA_PKCS1 = {"1.2.840.113549.1.1.11": "sha256", "1.2.840.113549.1.1.12": "sha384", "1.2.840.113549.1.1.13": "sha512"}
ECDSA = {"1.2.840.10045.4.3.2": "sha256", "1.2.840.10045.4.3.3": "sha384", "1.2.840.10045.4.3.4": "sha512"}
TST_COMPOUND_PREFIX = "captilo-eidas-v1:"


class TstFail(Exception):
    """A step of VERIFICATION_RULES.md 8.3 failed; the first failure decides."""

    def __init__(self, result, reason=None):
        super().__init__(reason or result)
        self.result, self.reason = result, reason


def _malformed():
    return TstFail("TST_INVALID", "malformed")


# --- reading DER: definite lengths only, minimal lengths, nothing left over -------------

class Asn:
    """One DER element: its tag byte, all its bytes, and its content bytes."""

    def __init__(self, tag, raw, body):
        self.tag, self.raw, self.body = tag, raw, body

    def kids(self):
        if not self.tag & 0x20:
            raise _malformed()
        return asn_list(self.body)


def asn_read(b, at):
    if at + 2 > len(b):
        raise _malformed()
    tag, n, p = b[at], b[at + 1], at + 2
    if tag & 0x1F == 0x1F or n == 0x80:          # high tag numbers, indefinite length (BER)
        raise _malformed()
    if n & 0x80:
        k = n & 0x7F
        if k > 4 or p + k > len(b) or b[p] == 0:
            raise _malformed()
        n = int.from_bytes(b[p:p + k], "big")
        p += k
        if n < 0x80:                              # DER: the short form when it fits
            raise _malformed()
    if p + n > len(b):
        raise _malformed()
    return Asn(tag, b[at:p + n], b[p:p + n]), p + n


def asn_list(b):
    out, at = [], 0
    while at < len(b):
        el, at = asn_read(b, at)
        out.append(el)
    return out


def asn_one(b):
    el, end = asn_read(b, 0)
    if end != len(b):
        raise _malformed()
    return el


def seq(el, tag=0x30):
    if el.tag != tag:
        raise _malformed()
    return el.kids()


def oid(el):
    if el.tag != 0x06 or not el.body or el.body[-1] & 0x80:
        raise _malformed()
    arcs, v, start = [], 0, True
    for c in el.body:
        if start and c == 0x80:
            raise _malformed()
        v, start = (v << 7) | (c & 0x7F), False
        if not c & 0x80:
            arcs.append(v)
            v, start = 0, True
    first = arcs[0]
    head = [0, first] if first < 40 else [1, first - 40] if first < 80 else [2, first - 80]
    return ".".join(str(x) for x in head + arcs[1:])


def integer(el):
    b = el.body
    if el.tag != 0x02 or not b or (len(b) > 1 and ((b[0] == 0 and b[1] < 0x80) or (b[0] == 0xFF and b[1] >= 0x80))):
        raise _malformed()
    return int.from_bytes(b, "big", signed=True)


def octets(el):
    if el.tag != 0x04:
        raise _malformed()
    return el.body


def bits(el):
    if el.tag != 0x03 or not el.body or el.body[0] != 0:    # whole bytes only
        raise _malformed()
    return el.body[1:]


def boolean(el):
    if el.tag != 0x01 or el.body not in (b"\x00", b"\xff"):
        raise _malformed()
    return el.body == b"\xff"


def algorithm(el):
    """AlgorithmIdentifier -> (OID, parameters element or None)."""
    k = seq(el)
    if not 1 <= len(k) <= 2:
        raise _malformed()
    return oid(k[0]), (k[1] if len(k) == 2 else None)


def no_params(p):
    return p is None or (p.tag == 0x05 and not p.body)


GENERALIZED = re.compile(r"^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.(\d+))?Z$")


def asn_time(el):
    """UTCTime or GeneralizedTime, always in UTC ("Z")."""
    try:
        s = el.body.decode("ascii")
    except UnicodeDecodeError:
        raise _malformed()
    if el.tag == 0x17 and re.fullmatch(r"\d{12}Z", s):     # UTCTime: YY >= 50 is 19YY (RFC 5280)
        yy = int(s[:2])
        s = ("19" if yy >= 50 else "20") + s
    elif el.tag != 0x18:
        raise _malformed()
    m = GENERALIZED.match(s)
    if not m:
        raise _malformed()
    micro = int((m.group(7) or "0")[:6].ljust(6, "0"))
    try:
        return datetime(*(int(x) for x in m.groups()[:6]), micro, tzinfo=timezone.utc)
    except ValueError:
        raise _malformed()


def list_time(s):
    return None if s is None else datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def show_time(t):
    return t.strftime("%Y-%m-%d %H:%M:%S UTC")


# --- certificates (RFC 5280) -------------------------------------------------------------

class Cert:
    def __init__(self, el):
        k = seq(el)
        if len(k) != 3:
            raise _malformed()
        self.raw, self.tbs_raw = el.raw, k[0].raw
        self.sig_alg = algorithm(k[1])
        self.signature = bits(k[2])
        t = seq(k[0])
        i = 1 if t and t[0].tag == 0xA0 else 0                  # [0] version
        if len(t) < i + 6:
            raise _malformed()
        self.same_alg = t[i + 1].raw == k[1].raw                # RFC 5280: both name one algorithm
        self.serial = integer(t[i])
        self.issuer = t[i + 2].raw
        validity = seq(t[i + 3])
        if len(validity) != 2 or t[i + 2].tag != 0x30 or t[i + 4].tag != 0x30:
            raise _malformed()
        self.not_before, self.not_after = asn_time(validity[0]), asn_time(validity[1])
        self.subject = t[i + 4].raw
        self.spki = t[i + 5]
        self.ext = {}                                           # OID -> (critical, value bytes)
        for x in t[i + 6:]:
            if x.tag in (0x81, 0x82):                           # issuer/subject unique IDs
                continue
            if x.tag != 0xA3:
                raise _malformed()
            outer = x.kids()
            if len(outer) != 1:
                raise _malformed()
            for e in seq(outer[0]):
                ek = seq(e)
                if len(ek) not in (2, 3):
                    raise _malformed()
                name = oid(ek[0])
                if name in self.ext:                            # each extension once (RFC 5280 4.2)
                    raise _malformed()
                self.ext[name] = (boolean(ek[1]) if len(ek) == 3 else False, octets(ek[-1]))


def public_key(spki):
    """('rsa', n, e) or ('ec', curve, point or None). Raises TstFail for a key type
    this script does not check."""
    k = seq(spki)
    if len(k) != 2:
        raise _malformed()
    kind, params = algorithm(k[0])
    data = bits(k[1])
    if kind in (OID_RSA, OID_RSA_PSS):
        nums = seq(asn_one(data))
        if len(nums) != 2:
            raise _malformed()
        n, e = integer(nums[0]), integer(nums[1])
        if n <= 0 or e < 3 or not e & 1:
            raise _malformed()
        return ("rsa", n, e)
    if kind == OID_EC_KEY and params is not None and params.tag == 0x06 and oid(params) in CURVES:
        curve = CURVES[oid(params)]
        return ("ec", curve, ec_point(curve, data))
    raise TstFail("TST_INVALID", "unsupported_algorithm")


# --- RSA (RFC 8017), by pow() --------------------------------------------------------------

HASH_OID_BYTES = {"sha256": bytes.fromhex("608648016503040201"), "sha384": bytes.fromhex("608648016503040202"),
                  "sha512": bytes.fromhex("608648016503040203")}


def _tlv(tag, body):
    return bytes([tag, len(body)]) + body                       # every length here is < 128


def digest_info(hash_name, digest, with_null):
    """DigestInfo ::= SEQUENCE { AlgorithmIdentifier, OCTET STRING digest } (RFC 8017 9.2).
    The parameters are NULL; RFC 8017 asks verifiers to accept them absent as well."""
    alg = _tlv(0x30, _tlv(0x06, HASH_OID_BYTES[hash_name]) + (b"\x05\x00" if with_null else b""))
    return _tlv(0x30, alg + _tlv(0x04, digest))


def rsa_pkcs1_verify(n, e, hash_name, message, sig):
    """RSASSA-PKCS1-v1_5: s^e mod n must be exactly 00 01 FF..FF 00 DigestInfo."""
    k = (n.bit_length() + 7) // 8
    s = int.from_bytes(sig, "big")
    if len(sig) != k or s >= n:
        return False
    em = pow(s, e, n).to_bytes(k, "big")
    h = hashlib.new(hash_name, message).digest()
    for with_null in (True, False):
        t = digest_info(hash_name, h, with_null)
        if k >= len(t) + 11 and em == b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t:
            return True
    return False


def mgf1(seed, length, hash_name):
    out, counter = b"", 0
    while len(out) < length:
        out += hashlib.new(hash_name, seed + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:length]


def rsa_pss_verify(n, e, hash_name, mgf_hash, salt_len, message, sig):
    """RSASSA-PSS, EMSA-PSS-VERIFY step by step (RFC 8017 8.1.2 and 9.1.2)."""
    s = int.from_bytes(sig, "big")
    if len(sig) != (n.bit_length() + 7) // 8 or s >= n:
        return False
    em_bits = n.bit_length() - 1
    em_len = (em_bits + 7) // 8
    m = pow(s, e, n)
    if m.bit_length() > em_bits:
        return False
    em = m.to_bytes(em_len, "big")
    m_hash = hashlib.new(hash_name, message).digest()
    h_len = len(m_hash)
    if em_len < h_len + salt_len + 2 or em[-1] != 0xBC:
        return False
    masked_db, h = em[:em_len - h_len - 1], em[em_len - h_len - 1:-1]
    spare = 8 * em_len - em_bits                                # leftmost bits that must be 0
    if masked_db[0] & (0xFF << (8 - spare)) & 0xFF:
        return False
    db = bytes(a ^ b for a, b in zip(masked_db, mgf1(h, len(masked_db), mgf_hash)))
    db = bytes([db[0] & (0xFF >> spare)]) + db[1:]
    pad = em_len - h_len - salt_len - 2
    if db[:pad] != bytes(pad) or db[pad] != 0x01:
        return False
    salt = db[len(db) - salt_len:] if salt_len else b""
    return hashlib.new(hash_name, bytes(8) + m_hash + salt).digest() == h


def pss_params(params):
    """RSASSA-PSS-params (RFC 8017 A.2.3) -> (hash, MGF1 hash, salt length). Defaults
    are SHA-1, which this script does not accept."""
    hash_name, mgf_hash, salt_len, trailer = "sha1", "sha1", 20, 1
    if not no_params(params):
        for x in seq(params):
            inner = x.kids()
            if len(inner) != 1:
                raise _malformed()
            if x.tag == 0xA0:
                hash_name = HASHES.get(algorithm(inner[0])[0], "?")
            elif x.tag == 0xA1:
                mgf, mp = algorithm(inner[0])
                mgf_hash = HASHES.get(algorithm(mp)[0], "?") if mgf == OID_MGF1 and mp is not None else "?"
            elif x.tag == 0xA2:
                salt_len = integer(inner[0])
            elif x.tag == 0xA3:
                trailer = integer(inner[0])
            else:
                raise _malformed()
    if hash_name not in HASH_OID_BYTES or mgf_hash not in HASH_OID_BYTES or trailer != 1 or not 0 <= salt_len <= 1024:
        raise TstFail("TST_INVALID", "unsupported_algorithm")
    return hash_name, mgf_hash, salt_len


# --- ECDSA on P-256 and P-384 (FIPS 186-4, SEC 1), affine coordinates ------------------------

class Curve:
    def __init__(self, name, p, b, n, gx, gy):
        self.name, self.p, self.a, self.b, self.n, self.g = name, p, p - 3, b, n, (gx, gy)


CURVES = {
    "1.2.840.10045.3.1.7": Curve(
        "P-256", 2 ** 256 - 2 ** 224 + 2 ** 192 + 2 ** 96 - 1,
        0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
        0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
        0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
        0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5),
    "1.3.132.0.34": Curve(
        "P-384", 2 ** 384 - 2 ** 128 - 2 ** 96 + 2 ** 32 - 1,
        0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF,
        0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973,
        0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7,
        0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F),
}


def ec_on_curve(c, pt):
    x, y = pt
    return 0 <= x < c.p and 0 <= y < c.p and (y * y - x * x * x - c.a * x - c.b) % c.p == 0


def ec_point(c, data):
    """An uncompressed (04 X Y) or compressed (02/03 X) point on the curve, else None."""
    size = (c.p.bit_length() + 7) // 8
    if len(data) == 1 + 2 * size and data[0] == 4:
        pt = (int.from_bytes(data[1:1 + size], "big"), int.from_bytes(data[1 + size:], "big"))
    elif len(data) == 1 + size and data[0] in (2, 3):
        x = int.from_bytes(data[1:], "big")
        y2 = (x * x * x + c.a * x + c.b) % c.p
        y = pow(y2, (c.p + 1) // 4, c.p)                        # both primes are 3 mod 4
        if y & 1 != data[0] & 1:
            y = c.p - y
        pt = (x, y)
    else:
        return None
    return pt if ec_on_curve(c, pt) else None                   # cofactor 1: on the curve = in the group


def ec_add(c, a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0] and (a[1] + b[1]) % c.p == 0:
        return None
    if a == b:
        lam = (3 * a[0] * a[0] + c.a) * pow(2 * a[1], -1, c.p) % c.p
    else:
        lam = (b[1] - a[1]) * pow(b[0] - a[0], -1, c.p) % c.p
    x = (lam * lam - a[0] - b[0]) % c.p
    return (x, (lam * (a[0] - x) - a[1]) % c.p)


def ec_mul(c, k, pt):
    out = None
    while k:
        if k & 1:
            out = ec_add(c, out, pt)
        pt = ec_add(c, pt, pt)
        k >>= 1
    return out


def ecdsa_verify(c, q, hash_name, message, sig):
    """sig is the DER SEQUENCE { r, s }. The hash is cut to the curve order's length."""
    try:
        rs = seq(asn_one(sig))
        if len(rs) != 2:
            return False
        r, s = integer(rs[0]), integer(rs[1])
    except TstFail:
        return False
    if q is None or not (1 <= r < c.n and 1 <= s < c.n):
        return False
    h = hashlib.new(hash_name, message).digest()
    z = int.from_bytes(h, "big") >> max(0, len(h) * 8 - c.n.bit_length())
    w = pow(s, -1, c.n)
    x = ec_add(c, ec_mul(c, z * w % c.n, c.g), ec_mul(c, r * w % c.n, q))
    return x is not None and x[0] % c.n == r


def signature_ok(key, alg, message, sig, cms_digest=None):
    """Checks a signature with one of the algorithms VERIFICATION_RULES.md 8.3 step 8 names.
    True or False; raises TstFail(unsupported_algorithm) for anything else. cms_digest is the
    SignerInfo's digest algorithm, used when the algorithm is plain rsaEncryption."""
    name, params = alg
    unsupported = TstFail("TST_INVALID", "unsupported_algorithm")
    if key[0] == "rsa":
        n, e = key[1], key[2]
        if n.bit_length() < 2048:
            raise unsupported
        if name in RSA_PKCS1:
            return rsa_pkcs1_verify(n, e, RSA_PKCS1[name], message, sig)
        if name == OID_RSA and cms_digest in HASH_OID_BYTES:
            return rsa_pkcs1_verify(n, e, cms_digest, message, sig)
        if name == OID_RSA_PSS:
            return rsa_pss_verify(n, e, *pss_params(params), message, sig)
    if key[0] == "ec" and name in ECDSA:
        return ecdsa_verify(key[1], key[2], ECDSA[name], message, sig)
    raise unsupported


# --- the list of services -----------------------------------------------------------------

def load_services(added_file=None):
    """The built-in list, plus the entries of a --tsa-list file (marked as added). Each
    anchor certificate must hash to its anchorSha256."""
    entries = [(e, False) for e in TSA_LIST]
    if added_file:
        with open(added_file, encoding="utf-8") as fh:
            extra = json.load(fh)
        if not isinstance(extra, dict) or not isinstance(extra.get("tsas"), list):
            raise ValueError("a --tsa-list file is {\"tsas\": [ ... ]}")
        entries += [(e, True) for e in extra["tsas"]]
    services = []
    for e, added in entries:
        try:
            der = base64.b64decode("".join(e["anchorCert"]), validate=True)
            if hashlib.sha256(der).hexdigest() != str(e["anchorSha256"]).lower():
                raise ValueError("its anchorCert does not hash to its anchorSha256")
            anchor = Cert(asn_one(der))
            services.append({
                "name": str(e["name"]), "added": added, "anchor": anchor, "key": public_key(anchor.spki),
                "qualifiedFrom": list_time(e["qualifiedFrom"]), "qualifiedUntil": list_time(e.get("qualifiedUntil")),
                "usedFrom": list_time(e["usedFrom"]), "usedUntil": list_time(e.get("usedUntil")),
            })
        except (KeyError, TypeError, ValueError, TstFail) as problem:
            raise ValueError(f"timestamp service entry {e.get('name', '?') if isinstance(e, dict) else '?'!r}: {problem}")
    return services


def in_period(t, start, end):
    return (start is None or start <= t) and (end is None or t <= end)


# --- the check, VERIFICATION_RULES.md 8.3 ------------------------------------------------------

def token_bytes(tst):
    """The DER token from a "tst" value, or TstFail (unsupported_format / malformed).
    Anything but an object with a string "t" (null included) is malformed; "t" must be
    canonical base64: no whitespace, and decoding then re-encoding gives the same text."""
    if not isinstance(tst, dict) or not isinstance(tst.get("t"), str):
        raise _malformed()
    if tst.get("f") != "rfc3161":
        raise TstFail("TST_INVALID", "unsupported_format")
    t = tst["t"]
    if not t or len(t) > MAX_TST_BASE64:
        raise _malformed()
    try:
        der = base64.b64decode(t, validate=True)
    except ValueError:
        raise _malformed()
    if base64.b64encode(der).decode("ascii") != t:
        raise _malformed()
    return der


def tst_imprints(event_id, picture_hash, metadata_hash):
    """The two messageImprints a Captilo token may carry, from verified values only."""
    compound = hashlib.sha256((TST_COMPOUND_PREFIX + event_id + ":" + picture_hash + ":" + metadata_hash).encode("utf-8"))
    return compound.digest(), bytes.fromhex(picture_hash)


def check_timestamp(tst, event_id, picture_hash, metadata_hash, services):
    """One VERIFIED proof's token. event_id found the chain record; picture_hash and
    metadata_hash were recomputed from the file and matched it. Returns a dict with
    "result" (TST_VALID / TST_INVALID / TST_UNKNOWN_TSA) and its details."""
    try:
        return _check_timestamp(token_bytes(tst), event_id, picture_hash, metadata_hash, services)
    except TstFail as f:
        return {"result": f.result, "reason": f.reason}
    except (ValueError, IndexError, TypeError, OverflowError):     # anything this reader did not expect
        return {"result": "TST_INVALID", "reason": "malformed"}


def _check_timestamp(der, event_id, picture_hash, metadata_hash, services):
    # 1. Parse: ContentInfo(signedData) -> SignedData -> TSTInfo inside, one SignerInfo.
    ci = seq(asn_one(der))
    if len(ci) != 2 or oid(ci[0]) != OID_SIGNED_DATA or ci[1].tag != 0xA0 or len(ci[1].kids()) != 1:
        raise _malformed()
    sd = seq(ci[1].kids()[0])
    if len(sd) < 4 or sd[1].tag != 0x31:
        raise _malformed()
    integer(sd[0])
    encap = seq(sd[2])
    if len(encap) != 2 or oid(encap[0]) != OID_TSTINFO or encap[1].tag != 0xA0 or len(encap[1].kids()) != 1:
        raise _malformed()                                       # the TSTInfo must be in the token
    tst_info_der = octets(encap[1].kids()[0])
    rest, certs = sd[3:], []
    if rest and rest[0].tag == 0xA0:                             # [0] certificates
        certs, rest = rest[0].kids(), rest[1:]
    if rest and rest[0].tag == 0xA1:                             # [1] crls (never read)
        rest = rest[1:]
    if len(rest) != 1 or rest[0].tag != 0x31:
        raise _malformed()
    signer_infos = rest[0].kids()
    if len(signer_infos) != 1:
        raise _malformed()
    si = seq(signer_infos[0])
    if len(si) < 5:
        raise _malformed()
    integer(si[0])
    sid, digest_alg = si[1], algorithm(si[2])
    i = 3
    signed_attrs = None
    if si[i].tag == 0xA0:                                        # [0] signedAttrs
        signed_attrs, i = si[i], i + 1
    if len(si) < i + 2:
        raise _malformed()
    sig_alg, signature = algorithm(si[i]), octets(si[i + 1])
    if si[i + 2:] and (len(si[i + 2:]) != 1 or si[i + 2].tag != 0xA1):   # [1] unsignedAttrs
        raise _malformed()

    # 2. The signer certificate: the one the SignerInfo names.
    if sid.tag == 0x30:                                          # issuer and serial number
        k = seq(sid)
        if len(k) != 2 or k[0].tag != 0x30:
            raise _malformed()
        issuer, serial = k[0].raw, integer(k[1])

        def named(c):
            return c.issuer == issuer and c.serial == serial
    elif sid.tag == 0x80:                                        # [0] subject key identifier
        def named(c):
            ski = c.ext.get(OID_SKI)
            return ski is not None and octets(asn_one(ski[1])) == sid.body
    else:
        raise _malformed()
    found = {}
    for el in certs:
        if el.tag == 0x30:                                       # other choices are not certificates
            c = Cert(el)
            if named(c):
                found[c.raw] = c
    if not found:
        raise TstFail("TST_INVALID", "signer_cert_missing")
    if len(found) > 1:                                           # two different certificates fit: ambiguous
        raise _malformed()
    signer = next(iter(found.values()))

    # 3. The anchor, from the list only: its subject is the signer certificate's issuer, and
    #    its key signed the signer certificate.
    candidates = [s for s in services if s["anchor"].subject == signer.issuer]
    if not candidates:
        raise TstFail("TST_UNKNOWN_TSA")
    if not signer.same_alg:
        raise TstFail("TST_INVALID", "cert_signature")
    service, checked = None, 0
    for s in candidates:
        try:
            if signature_ok(s["key"], signer.sig_alg, signer.tbs_raw, signer.signature):
                service = s
                break
            checked += 1
        except TstFail:                                          # an algorithm this script does not check
            pass
    if service is None:
        raise TstFail("TST_INVALID", "cert_signature" if checked else "unsupported_algorithm")
    anchor = service["anchor"]

    # 4. TSTInfo: version 1, a SHA-256 imprint of 32 bytes, genTime as GeneralizedTime.
    info = seq(asn_one(tst_info_der))
    if len(info) < 5 or integer(info[0]) != 1:
        raise _malformed()
    oid(info[1])                                                 # policy
    mi = seq(info[2])
    if len(mi) != 2:
        raise _malformed()
    imprint_alg, imprint_params = algorithm(mi[0])
    hashed = octets(mi[1])
    if imprint_alg != "2.16.840.1.101.3.4.2.1" or not no_params(imprint_params) or len(hashed) != 32:
        raise _malformed()
    integer(info[3])                                             # serialNumber
    if info[4].tag != 0x18:
        raise _malformed()
    gen_time = asn_time(info[4])
    tst_extensions, expected = {}, [0x30, 0x01, 0x02, 0xA0, 0xA1]   # accuracy, ordering, nonce, tsa, extensions
    for el in info[5:]:
        if el.tag not in expected:
            raise _malformed()
        expected = expected[expected.index(el.tag) + 1:]
        if el.tag == 0xA1:                                       # [1] IMPLICIT Extensions
            for e in el.kids():
                ek = seq(e)
                if len(ek) not in (2, 3):
                    raise _malformed()
                tst_extensions[oid(ek[0])] = octets(ek[-1])

    # 5. Times, at genTime: both certificates valid then (expired since does not matter),
    #    and genTime inside the time Captilo used this service.
    for c in (signer, anchor):
        if not c.not_before <= gen_time <= c.not_after:
            raise TstFail("TST_INVALID", "cert_expired")
    if not in_period(gen_time, service["usedFrom"], service["usedUntil"]):
        raise TstFail("TST_UNKNOWN_TSA")

    # 6. Signer usage: extended key usage critical and exactly timeStamping; not a CA.
    try:
        eku = signer.ext.get(OID_EKU)
        if eku is None or not eku[0] or [oid(x) for x in seq(asn_one(eku[1]))] != [OID_TIME_STAMPING]:
            raise TstFail("TST_INVALID", "cert_usage")
        bc = signer.ext.get(OID_BASIC_CONSTRAINTS)
        if bc is not None:
            k = seq(asn_one(bc[1]))
            if k and k[0].tag == 0x01 and boolean(k[0]):
                raise TstFail("TST_INVALID", "cert_usage")
    except TstFail as f:
        raise TstFail("TST_INVALID", "cert_usage") if f.reason == "malformed" else f

    # 7. Signed attributes: contentType, messageDigest over the TSTInfo, and the signing
    #    certificate named by its hash.
    digest_name = HASHES.get(digest_alg[0])
    if digest_name is None:
        raise TstFail("TST_INVALID", "unsupported_algorithm")
    if signed_attrs is None:
        raise TstFail("TST_INVALID", "signed_attrs")
    try:
        attrs = {}
        for a in signed_attrs.kids():
            ak = seq(a)
            name = oid(ak[0])
            if len(ak) != 2 or name in attrs:
                raise _malformed()
            attrs[name] = seq(ak[1], 0x31)
        ok = (len(attrs.get(OID_CONTENT_TYPE, [])) == 1 and oid(attrs[OID_CONTENT_TYPE][0]) == OID_TSTINFO
              and len(attrs.get(OID_MESSAGE_DIGEST, [])) == 1
              and octets(attrs[OID_MESSAGE_DIGEST][0]) == hashlib.new(digest_name, tst_info_der).digest())
        named_by_hash = []
        if OID_SIGNING_CERT_V2 in attrs:                         # ESSCertIDv2: hash algorithm (default SHA-256), hash
            first = seq(seq(attrs[OID_SIGNING_CERT_V2][0])[0])[0]
            ids = seq(first)
            alg_name = HASHES.get(algorithm(ids[0])[0]) if ids[0].tag == 0x30 else "sha256"
            got = octets(ids[1] if ids[0].tag == 0x30 else ids[0])
            named_by_hash.append(alg_name is not None and got == hashlib.new(alg_name, signer.raw).digest())
        if OID_SIGNING_CERT in attrs:                            # ESSCertID: SHA-1 hash
            first = seq(seq(attrs[OID_SIGNING_CERT][0])[0])[0]
            named_by_hash.append(octets(seq(first)[0]) == hashlib.sha1(signer.raw).digest())
        if not (ok and named_by_hash and all(named_by_hash)):
            raise TstFail("TST_INVALID", "signed_attrs")
    except (TstFail, IndexError) as f:
        if isinstance(f, TstFail) and f.reason != "malformed":
            raise
        raise TstFail("TST_INVALID", "signed_attrs")

    # 8. The signature over the signed attributes, re-tagged as a SET (RFC 5652 5.4).
    message = b"\x31" + signed_attrs.raw[1:]
    if not signature_ok(public_key(signer.spki), sig_alg, message, signature, digest_name):
        raise TstFail("TST_INVALID", "signature")

    # 9. The imprint, from the verified eventId and the recomputed hashes.
    compound, photo_only = tst_imprints(event_id, picture_hash, metadata_hash)
    if hashed == compound:
        coverage = "photo+record"
    elif hashed == photo_only:
        coverage = "photo"
    else:
        raise TstFail("TST_INVALID", "imprint_mismatch")

    # 10. Qualified: in the list's qualified period AND the service's own signed statement.
    qualified = False
    if in_period(gen_time, service["qualifiedFrom"], service["qualifiedUntil"]) and OID_QC_STATEMENTS in tst_extensions:
        try:
            qualified = any(oid(seq(st)[0]) == OID_QTST_STATEMENT for st in seq(asn_one(tst_extensions[OID_QC_STATEMENTS])))
        except (TstFail, IndexError):
            qualified = False
    return {"result": "TST_VALID", "reason": None, "genTime": show_time(gen_time), "name": service["name"],
            "addedList": service["added"], "qualified": qualified, "coverage": coverage}


def timestamp_line(e, offline):
    """The wording of VERIFICATION_RULES.md 8.4 (English)."""
    r = e["result"]
    if r == "TST_VALID":
        when = e["genTime"] + (" (time of upload, not of capture)" if offline else "")
        name = e["name"] + (" [from the list added with --tsa-list, not Captilo's list]" if e.get("addedList") else "")
        covers = "Covers the photo and its record." if e["coverage"] == "photo+record" else "Covers the photo only."
        return f"eIDAS timestamp checked: {when}, {name}{', qualified' if e['qualified'] else ''}. {covers}"
    if r == "TST_ABSENT":
        return "No eIDAS timestamp in this file."
    if r == "TST_INVALID":
        # The public page only logs the reason (VERIFICATION_RULES.md 8.4). This script is a
        # local tool for experts, so it prints it.
        return f"The eIDAS timestamp in this file does not check out. (reason: {e['reason']})"
    if r == "TST_UNKNOWN_TSA":
        return "Timestamp from a service not on Captilo's list; not checked."
    return "Timestamp not checked: the proof is not verified."


def save_timestamp(folder, r, tst, service_by_name, pdf=""):
    """--save-timestamp: the token as <eventId>.tst (DER) and the recipe to check it. When
    another certificate's different token of the same proof is already there, the name
    gets this certificate's file name: <eventId>__<file>.tst (then -2, -3, ...)."""
    try:
        der = token_bytes(tst)
    except TstFail:
        return None
    os.makedirs(folder, exist_ok=True)
    stem = re.sub(r"[^A-Za-z0-9._-]+", "_", os.path.splitext(os.path.basename(pdf))[0]) or "certificate"
    names = [r["eventId"], f"{r['eventId']}__{stem}"] + [f"{r['eventId']}__{stem}-{i}" for i in range(2, 1000)]
    for name in names:
        path = os.path.join(folder, name + ".tst")
        if not os.path.exists(path) or open(path, "rb").read() == der:
            break
    base = os.path.join(folder, name)
    with open(base + ".tst", "wb") as fh:
        fh.write(der)
    compound, photo_only = tst_imprints(r["eventId"], r["pictureHash"], r["metadataHash"])
    lines = [
        f"eIDAS timestamp token of Captilo proof {r['eventId']} (page {r['page']}).",
        f"This script's result: {r['eidas']['result']}" + (f" ({r['eidas']['reason']})" if r["eidas"].get("reason") else ""),
        "",
        "The token's messageImprint (SHA-256) is, for tokens since the A1 review (covers the photo and its record):",
        f"  SHA-256(UTF-8(\"{TST_COMPOUND_PREFIX}{r['eventId']}:{r['pictureHash']}:{r['metadataHash']}\"))",
        f"  = {compound.hex()}",
        "For older tokens (covers the photo only) it is the picture hash itself:",
        f"  {photo_only.hex()}",
        "The event ID, picture hash and metadata hash above are the ones this script recomputed",
        "and found on the Sonic blockchain. Hex in lowercase, no 0x.",
        "",
        "Check it with OpenSSL (root.pem = the root certificate of the service's chain):",
        f"  openssl ts -verify -digest {compound.hex()} -in {name}.tst -token_in -CAfile root.pem",
    ]
    s = service_by_name.get((r["eidas"].get("name"), r["eidas"].get("addedList")))
    if s is not None:
        pem = base64.b64encode(s["anchor"].raw).decode("ascii")
        with open(base + ".anchor.pem", "w", encoding="ascii") as fh:
            fh.write("-----BEGIN CERTIFICATE-----\n" + "\n".join(pem[i:i + 64] for i in range(0, len(pem), 64))
                     + "\n-----END CERTIFICATE-----\n")
        lines += [
            f"Or with the service's anchor from this script's list ({s['name']}), saved beside the token:",
            f"  openssl ts -verify -digest {compound.hex()} -in {name}.tst -token_in"
            f" -CAfile {name}.anchor.pem -partial_chain",
        ]
    lines += [
        "OpenSSL checks the signature, the chain and the imprint, but not the list's periods or the",
        "qualified statement, and its ts command cannot check RSA-PSS tokens. The EU validator (DSS)",
        "also checks revocation, online.",
    ]
    with open(base + ".txt", "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    return base + ".tst"


# ---------------------------------------------------------------------------
# The chain
# ---------------------------------------------------------------------------

def rpc_call(rpc, method, params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    request = urllib.request.Request(
        rpc, data=body, headers={"Content-Type": "application/json", "User-Agent": "captilo-independent-verifier"}
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        reply = json.load(response)
    if "error" in reply:
        raise RuntimeError(reply["error"])
    return reply["result"]


def get_proof(rpc, registry, event_id):
    key = event_id.replace("-", "").lower().rjust(64, "0")
    result = rpc_call(rpc, "eth_call", [{"to": registry, "data": GET_PROOF + key}, "latest"])
    if not isinstance(result, str) or len(result) < 2 + 64 * 8:
        raise RuntimeError("unexpected reply")
    words = [result[2 + 64 * i: 2 + 64 * (i + 1)].lower() for i in range(8)]
    return {
        "pictureHash": words[0],
        "metadataHash": words[1],
        "blockTimestamp": int(words[5], 16),
        "version": int(words[6], 16),
        "exists": int(words[7], 16) == 1,
    }


def utc(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def check_proof(p, rpc, registry):
    if not p["eventId"]:
        return {"verdict": "UNCHECKED", "reason": "no_event_id"}
    if not p["metadataHash"]:
        return {"verdict": "UNCHECKED", "reason": "record_missing"}
    if not p["pictureHash"]:
        return {"verdict": "UNCHECKED", "reason": "picture_unreadable"}
    try:
        chain = get_proof(rpc, registry, p["eventId"])
    except Exception as e:  # network, HTTP, RPC error: could not look, never "not recorded"
        return {"verdict": "LOOKUP_FAILED", "reason": "lookup_failed", "error": str(e)[:120]}
    if not chain["exists"]:
        return {"verdict": "NOT_FOUND", "reason": None}
    zero = "0" * 64
    if chain["pictureHash"] == zero or chain["metadataHash"] == zero:
        return {"verdict": "UNCHECKED", "reason": "chain_record_incomplete"}
    photo_ok = chain["pictureHash"] == p["pictureHash"]
    record_ok = chain["metadataHash"] == p["metadataHash"]
    verdict = ("VERIFIED" if photo_ok and record_ok else "TAMPERED_BOTH" if not photo_ok and not record_ok
               else "TAMPERED_DETAILS" if photo_ok else "TAMPERED_PHOTO")
    signed_offline = False
    spoofed = False
    try:
        record = json.loads(p["metaCanon"])
        cap = record.get("capture") or {}
        signed_offline = bool(cap.get("isOffline"))
        # Only a positive signed flag counts; no location or no flag says nothing.
        spoofed = (record.get("location") or {}).get("isMocked") is True
    except (ValueError, AttributeError):
        pass
    if chain["version"] == VERSION_NONCE_VERIFIED:
        network = "online"
    elif chain["blockTimestamp"] >= VERSION_BYTE_SINCE:
        network = "offline"
    else:
        network = "unconfirmed"
    if signed_offline:
        network = "offline"
    # The record's flags count only when its hash matched the chain.
    return {"verdict": verdict, "reason": None, "anchored": chain["blockTimestamp"], "network": network,
            "spoofedLocation": spoofed and record_ok}


# ---------------------------------------------------------------------------

def printed_text(buf, poppler):
    """The text of the bytes that are checked. pdftotext gets them under a plain name: on Windows
    it cannot open some names, such as an accented letter as an iPhone writes it."""
    exe = os.path.join(os.path.abspath(poppler), "pdftotext") if poppler else "pdftotext"
    with tempfile.TemporaryDirectory() as folder:
        with open(os.path.join(folder, "check.pdf"), "wb") as f:
            f.write(buf)
        out = subprocess.run([exe, "-raw", "-enc", "UTF-8", "check.pdf", "-"], check=True, capture_output=True, cwd=folder).stdout
    return out.decode("utf-8", errors="replace")


def verify(pdf, rpc, registry, poppler, services=None, save_dir=None):
    """services: the timestamp services (load_services()); None = the built-in list.
    save_dir: --save-timestamp, where each VERIFIED proof's token is written."""
    buf = open(pdf, "rb").read()
    try:
        objects, trailer, file_problem = read_file(buf)
        resaved = file_problem == RESAVED
        if resaved:
            file_problem = None
        doc = Doc(objects, trailer)
        root, pages = doc.pages()
        fields = form_fields(doc, root)
        kind, data = embedded_record(doc, root, fields)
        report = report_record(fields)
    except Unreadable:
        raise NotACertificate("This PDF could not be opened as a Captilo certificate.")

    if kind == "SINGLE_PROOF":
        if not isinstance(data, dict) or data.get("v") != 2 or not isinstance(data.get("m"), dict):
            raise NotACertificate("An older certificate format that is no longer supported.")
        listed = [data["m"]]
    else:
        proofs = data.get("proofs") if isinstance(data, dict) else None
        if data.get("v") != 3 or data.get("type") != "multi-proof" or not isinstance(proofs, list) or not proofs:
            raise NotACertificate("An older certificate format that is no longer supported.")
        if len(proofs) > MAX_PROOFS:
            raise NotACertificate(f"A certificate holds at most {MAX_PROOFS} proofs.")
        listed = [p if isinstance(p, dict) else {} for p in proofs]

    # A report certificate: k report pages in front of the proof pages, judged with the
    # signed report record. Without a record there are no report pages.
    k = max(0, len(pages) - len(listed)) if report else 0
    report_problems = []
    for i, (page, inh) in enumerate(pages[:k]):
        try:
            pr = check_report_page(doc, page, inh, i + 1)
        except Unreadable:
            pr = ("TAMPERED_CERTIFICATE", "content_unreadable")
        if pr:
            report_problems.append(pr)
    reads = []
    for i, (page, inh) in enumerate(pages[k:]):
        try:
            reads.append(check_page(doc, page, inh, k + i + 1))
        except Unreadable:
            reads.append((None, ("TAMPERED_CERTIFICATE", "content_unreadable")))
    problems = [p for _, p in reads if p]
    structure = (file_problem or document_problem(doc, root)
                 or next((p for p in problems if p[0] == "TAMPERED_CERTIFICATE"), None)
                 or (problems[0] if problems else None))

    proofs = []
    for i, p in enumerate(listed):
        canon = p.get("metaCanon") if isinstance(p.get("metaCanon"), str) and p.get("metaCanon") else None
        eid = p.get("blockchainEventId")
        photo = reads[i][0] if i < len(reads) else None
        proofs.append({
            "eventId": eid.lower() if isinstance(eid, str) and UUID.match(eid) else None,
            "metaCanon": canon,
            "pictureHash": hashlib.sha256(photo).hexdigest() if photo else None,
            "metadataHash": hashlib.sha256(canon.encode("utf-8")).hexdigest() if canon else None,
            # The eIDAS token (VERIFICATION_RULES.md 8.1): a claim until it is checked.
            "hasTst": "tst" in p,
            "tst": p.get("tst"),
        })

    has_record = any(p["metaCanon"] for p in proofs)
    s = structure if has_record else None
    problem = None
    report_info = None
    if report is not None:
        if report_problems and report_problems[0][0] == "UNCHECKED":
            problem = ("UNCHECKED", "edited_after_issue")
        else:
            report_info, _code = check_report_part(report, len(pages), report_problems[0] if report_problems else None,
                                                   report_pages_hash(doc, pages[:k]), proofs)
            if report_info is None:
                problem = ("TAMPERED_CERTIFICATE", "report_part")
    if problem:
        pass
    elif report is None and len(pages) != len(proofs):
        problem = ("TAMPERED_CERTIFICATE", "page_count_mismatch")
    elif s and s[0] == "TAMPERED_CERTIFICATE":
        problem = ("TAMPERED_CERTIFICATE", "page_structure")
    elif s:
        problem = ("UNCHECKED", "edited_after_issue")
    elif has_record:
        printed = re.sub(r"\s+", "", printed_text(buf, poppler))
        if len(printed) > 50 and not all(re.sub(r"\s+", "", p["metaCanon"]) in printed for p in proofs if p["metaCanon"]):
            problem = ("TAMPERED_CERTIFICATE", "printed_record_mismatch")
    if problem:
        return {"verdict": problem[0], "reason": problem[1], "proofCount": len(proofs), "verifiedCount": 0,
                "multi": kind == "MULTI_PROOF", "perProof": [], "pages": len(pages)}

    if services is None:
        services = load_services()
    per = []
    for i, p in enumerate(proofs):
        r = check_proof(p, rpc, registry)
        r.update(page=i + 1, eventId=p["eventId"], pictureHash=p["pictureHash"], metadataHash=p["metadataHash"])
        # The eIDAS token: only for a VERIFIED proof, never changing its verdict (8.3).
        if r["verdict"] != "VERIFIED":
            r["eidas"] = {"result": "TST_NOT_CHECKED", "reason": None}
        elif not p["hasTst"]:
            r["eidas"] = {"result": "TST_ABSENT", "reason": None}
        else:
            r["eidas"] = check_timestamp(p["tst"], p["eventId"], p["pictureHash"], p["metadataHash"], services)
        r["hasTst"] = p["hasTst"]
        if save_dir and r["verdict"] == "VERIFIED" and p["hasTst"]:
            r["savedTo"] = save_timestamp(save_dir, r, p["tst"], {(s_["name"], s_["added"]): s_ for s_ in services}, pdf)
        per.append(r)
    count = sum(1 for r in per if r["verdict"] == "VERIFIED")
    if kind == "SINGLE_PROOF":
        verdict, reason = per[0]["verdict"], per[0]["reason"]
    else:
        verdict = "MULTI_VERIFIED" if count == len(per) else "MULTI_PARTIAL" if count else "MULTI_NOT_VERIFIED"
        reason = None
    return {"verdict": verdict, "reason": reason, "proofCount": len(per), "verifiedCount": count,
            "multi": kind == "MULTI_PROOF", "perProof": per, "pages": len(pages), "report": report_info,
            "resaved": resaved}


EXPLAIN = {
    "page_count_mismatch": "pages were added or removed",
    "page_structure": "a page draws something the Captilo app never draws, so what it shows is not the recorded picture",
    "file_structure": "the file holds two readings (objects not where its cross-reference says)",
    "edited_after_issue": "the file was edited after it was issued (for example, saved again with comments)",
    "printed_record_mismatch": "the record printed on the page is not the embedded record",
    "report_part": "the report pages are not the ones the photographer signed (pages added, removed or changed)",
    "no_event_id": "no valid Event ID",
    "record_missing": "no embedded record (older certificate formats are not supported)",
    "picture_unreadable": "no JPEG photo on the page",
    "chain_record_incomplete": "the chain record is incomplete",
    "lookup_failed": "the blockchain could not be read; try again",
}


def main():
    parser = argparse.ArgumentParser(description="Check a Captilo certificate without Captilo.")
    parser.add_argument("pdf")
    parser.add_argument("--rpc", default=DEFAULT_RPC, help="any Sonic mainnet RPC endpoint")
    parser.add_argument("--poppler", default="", help="folder with pdftotext, if not on PATH")
    parser.add_argument("--registry", default=REGISTRY, help="registry contract, if the certificate's transaction went elsewhere")
    parser.add_argument("--json", action="store_true", help="print the result as JSON")
    parser.add_argument("--tsa-list", help="a JSON file of timestamp services ({\"tsas\": [...]}, the shape of"
                        " VERIFICATION_RULES.md 8.2) to accept IN ADDITION to Captilo's list; results from it are marked")
    parser.add_argument("--save-timestamp", metavar="DIR", help="write each verified proof's eIDAS token as"
                        " <eventId>.tst, with a .txt holding the imprint recipe and the openssl command")
    args = parser.parse_args()
    try:
        services = load_services(args.tsa_list)
    except (OSError, ValueError) as e:
        parser.error(f"--tsa-list: {e}" if args.tsa_list else str(e))
    # A report's text may hold any script; a Windows console that cannot show a character
    # gets a replacement mark rather than a crash.
    try:
        sys.stdout.reconfigure(errors="replace")
    except AttributeError:
        pass

    try:
        chain_id = int(rpc_call(args.rpc, "eth_chainId", []), 16)
    except Exception as e:
        print(f"Could not reach the Sonic node {args.rpc} ({e}). Nothing was checked; try again.")
        sys.exit(3)
    if chain_id != SONIC_CHAIN_ID:
        sys.exit(f"The RPC endpoint is chain {chain_id}, not Sonic mainnet ({SONIC_CHAIN_ID}).")

    try:
        result = verify(args.pdf, args.rpc, args.registry, args.poppler, services, args.save_timestamp)
    except NotACertificate as e:
        if args.json:
            print(json.dumps({"verdict": "NOT_A_CERTIFICATE", "reason": str(e)}))
        else:
            print(f"NOT CHECKED: {e}")
        sys.exit(2)

    if args.json:
        print(json.dumps(result))
    else:
        print(f"Registry {args.registry} on Sonic (chain {chain_id}) via {args.rpc}\n")
        if not result["perProof"]:
            print(f"{result['verdict']}: {EXPLAIN.get(result['reason'], result['reason'])}. Nothing was looked up.")
        for r in result["perProof"]:
            print(f"Page {r['page']}: event {r['eventId'] or '-'}")
            print(f"  picture SHA-256 (the photo the page draws)  {r['pictureHash'] or '-'}")
            print(f"  record SHA-256 (embedded metaCanon)        {r['metadataHash'] or '-'}")
            line = f"  {r['verdict']}"
            if r.get("reason"):
                line += f": {EXPLAIN.get(r['reason'], r['reason'])}"
            print(line)
            if "anchored" in r:
                print(f"  anchored at {utc(r['anchored'])}; capture {r['network']}"
                      + (" (device-clock time, capture grade at most C)" if r["network"] == "offline" else "")
                      + (" (as recorded by the device; not confirmed by the server)" if r["network"] == "unconfirmed" else ""))
            if r.get("spoofedLocation"):
                print("  SPOOF LOCATION DETECTED: the recorded location came from a location-simulation app; the place is not confirmed")
            # The eIDAS token beside the verdict (VERIFICATION_RULES.md 8.4); for a proof that
            # is not verified, said only when the certificate carries a token.
            e = r.get("eidas")
            if e and (e["result"] != "TST_NOT_CHECKED" or r.get("hasTst")):
                line = timestamp_line(e, r.get("network") == "offline")
                if e["result"] == "TST_UNKNOWN_TSA" and args.tsa_list:
                    line = line.replace("not on Captilo's list", "on neither Captilo's list nor the added list")
                print("  " + line)
            if r.get("savedTo"):
                print(f"  token saved: {r['savedTo']} (recipe and openssl command in the .txt beside it)")
        if result["perProof"]:
            print(f"\n{result['verdict']}: {result['verifiedCount']} of {result['proofCount']} proof(s) verified.")
        if result.get("resaved") and result["verdict"] in ("VERIFIED", "MULTI_VERIFIED"):
            print("The file was saved again with another program; the pictures and the records are unchanged.")
        rep_info = result.get("report")
        if rep_info:
            # Named as a Captilo report with its template, and what the check shows
            # (VERIFICATION_RULES.md 3.1, wording of 2026-10-29).
            template = REPORT_TEMPLATE_NAMES.get(rep_info.get("templateId", ""), "Report")
            if result["verdict"] in ("VERIFIED", "MULTI_VERIFIED"):
                print(f"Captilo report · {template}: pages 1-{rep_info['pages']} are unchanged since signing"
                      " and were signed by the same device as the photos.")
                print("  The details in the report were entered by its author. The check shows that they have"
                      " not changed since signing, not who wrote them or whether they are true.")
                if rep_info.get("sender"):
                    print("  From: " + "; ".join(rep_info["sender"]))
            else:
                print(f"Captilo report · {template}, pages 1-{rep_info['pages']}. Not every photo verified,"
                      " so the device that signed the report is not confirmed.")
    if result["verdict"] in ("VERIFIED", "MULTI_VERIFIED"):
        sys.exit(0)
    if any(r["verdict"] == "LOOKUP_FAILED" for r in result["perProof"]):
        sys.exit(3)
    sys.exit(1)


if __name__ == "__main__":
    main()
