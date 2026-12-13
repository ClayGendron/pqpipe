#!/usr/bin/env python3
"""
gen_anchors.py - Generate src/anchors_data.h (embedded TLS trust anchors).

Usage:
    python3 scripts/gen_anchors.py anchors/*.pem > src/anchors_data.h

Only the Python standard library is used. Each PEM certificate is parsed
just far enough (DER) to extract the subject DN and the public key, in the
form BearSSL's br_x509_trust_anchor expects. The output is plain C89: the
key union is filled at runtime by anchors.c, never with designated initializers.
"""

import base64
import hashlib
import re
import sys

CURVES = {
    "2a8648ce3d030107": ("BR_EC_secp256r1", "P-256"),
    "2b81040022": ("BR_EC_secp384r1", "P-384"),
    "2b81040023": ("BR_EC_secp521r1", "P-521"),
}
OID_RSA = "2a864886f70d010101"
OID_EC = "2a8648ce3d0201"


def tlv(buf, off):
    """Return (tag, value_start, value_end, next_off) of a DER TLV."""
    tag = buf[off]
    ln = buf[off + 1]
    off += 2
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(buf[off:off + n], "big")
        off += n
    return tag, off, off + ln, off + ln


def children(buf, start, end):
    out = []
    off = start
    while off < end:
        t, vs, ve, off2 = tlv(buf, off)
        out.append((t, off, vs, ve))
        off = off2
    return out


def strip_int(b):
    while len(b) > 1 and b[0] == 0:
        b = b[1:]
    return b


def parse_cert(der):
    _, vs, ve, _ = tlv(der, 0)                      # Certificate
    tbs = children(der, vs, ve)[0]                   # TBSCertificate
    f = children(der, tbs[2], tbs[3])
    if f[0][0] == 0xA0:                              # [0] version
        f = f[1:]
    # serial, sigalg, issuer, validity, subject, spki
    validity = f[3]
    subject = f[4]
    spki = f[5]
    subject_der = der[subject[1]:subject[3]]
    v = children(der, validity[2], validity[3])
    not_after = der[v[1][2]:v[1][3]].decode()
    alg, bits = children(der, spki[2], spki[3])
    alg_c = children(der, alg[2], alg[3])
    oid = der[alg_c[0][2]:alg_c[0][3]].hex()
    key = der[bits[2] + 1:bits[3]]                   # skip unused-bits byte
    if oid == OID_RSA:
        _, s, e, _ = tlv(key, 0)
        n_t, e_t = children(key, s, e)
        n = strip_int(key[n_t[2]:n_t[3]])
        ex = strip_int(key[e_t[2]:e_t[3]])
        return subject_der, not_after, ("RSA", n, ex)
    if oid == OID_EC:
        curve = der[alg_c[1][2]:alg_c[1][3]].hex()
        if curve not in CURVES:
            raise ValueError("unsupported curve " + curve)
        return subject_der, not_after, ("EC", CURVES[curve], key)
    raise ValueError("unsupported key algorithm " + oid)


def name_of(pem_text):
    m = re.search(r"# (.+)", pem_text)
    return m.group(1).strip() if m else ""


def c_array(name, data):
    lines = ["static const unsigned char %s[] = {" % name]
    for i in range(0, len(data), 12):
        chunk = ", ".join("0x%02X" % b for b in data[i:i + 12])
        lines.append("    " + chunk + ("," if i + 12 < len(data) else ""))
    lines.append("};")
    return "\n".join(lines)


def main(paths):
    out = []
    out.append("/*")
    out.append(" * anchors_data.h - Embedded TLS trust anchors (GENERATED, do not edit)")
    out.append(" *")
    out.append(" * Regenerate with: make anchors (scripts/gen_anchors.py, anchors/ PEMs)")
    out.append(" */")
    out.append("")
    entries = []
    idx = 0
    for path in paths:
        text = open(path).read()
        for b64 in re.findall(r"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----",
                              text, re.S):
            der = base64.b64decode("".join(b64.split()))
            subj, not_after, key = parse_cert(der)
            fp = hashlib.sha256(der).hexdigest().upper()
            label = path.rsplit("/", 1)[-1]
            out.append("/* [%d] %s" % (idx, label))
            out.append(" *     notAfter %s" % not_after)
            out.append(" *     SHA-256  %s */" % fp)
            out.append(c_array("TA%d_DN" % idx, subj))
            if key[0] == "RSA":
                out.append(c_array("TA%d_RSA_N" % idx, key[1]))
                out.append(c_array("TA%d_RSA_E" % idx, key[2]))
                entries.append("    { TA%d_DN, sizeof TA%d_DN, 0, 0, 0, 0, "
                               "TA%d_RSA_N, sizeof TA%d_RSA_N, TA%d_RSA_E, sizeof TA%d_RSA_E }"
                               % ((idx,) * 6))
            else:
                curve = key[1][0]
                out.append(c_array("TA%d_EC_Q" % idx, key[2]))
                entries.append("    { TA%d_DN, sizeof TA%d_DN, 1, %s, "
                               "TA%d_EC_Q, sizeof TA%d_EC_Q, 0, 0, 0, 0 }"
                               % (idx, idx, curve, idx, idx))
            out.append("")
            idx += 1
    out.append("/* dn, dn_len, is_ec, curve, q, q_len (EC) | n, n_len, e, e_len (RSA) */")
    out.append("static const anchor_embedded_t ANCHORS_EMBEDDED[] = {")
    out.append(",\n".join(entries))
    out.append("};")
    out.append("")
    out.append("#define ANCHORS_EMBEDDED_COUNT %d" % idx)
    print("\n".join(out))


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.stderr.write(__doc__)
        sys.exit(2)
    main(sys.argv[1:])
