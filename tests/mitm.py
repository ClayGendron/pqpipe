# mitm.py LPORT UPHOST UPPORT MODE : single-connection TLS record-level MITM (test only)
import socket, sys, select
lport, uh, up, mode = int(sys.argv[1]), sys.argv[2], int(sys.argv[3]), sys.argv[4]
arg = int(mode.split(':')[1]) if ':' in mode else 0
kind = mode.split(':')[0]
ls = socket.socket(); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
ls.bind(('127.0.0.1', lport)); ls.listen(1)
c, _ = ls.accept()
s = socket.create_connection((uh, up))
buf = {c: b'', s: b''}
nrec = {c: 0, s: 0}
n23 = [0]
sccs = [0]
log = []
def flip(b, i):
    return b[:i] + bytes([b[i] ^ 1]) + b[i + 1:]
def modify_ch(r):
    body = bytearray(r)
    if kind == 'tamper-ch':
        body[5 + 4 + 2] ^= 1            # first byte of client random
    if kind == 'downgrade13':
        # ciphers 0x1303/1302/1301 -> TLS 1.2 suites and supported_versions -> 0x0a0a
        i = bytes(body).find(b'\x00\x06\x13\x03\x13\x02\x13\x01')
        if i >= 0:
            body[i + 2:i + 8] = b'\xcc\xa9\xc0\x30\xc0\x2f'
        i = bytes(body).find(b'\x00\x2b\x00\x03\x02\x03\x04')
        if i >= 0:
            body[i:i + 2] = b'\x0a\x0a'
    return bytes(body)
def process(src, dst, rec):
    """return (bytes_to_send, close_after)"""
    typ = rec[0]
    nrec[src] += 1
    if src is c:
        if nrec[c] == 1 and kind == 'fake-hrr':
            sid = rec[5 + 4 + 2 + 32 + 1: 5 + 4 + 2 + 32 + 1 + 32]
            hrr = (b'\x03\x03' + bytes.fromhex('CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C')
                   + b'\x20' + sid + b'\x13\x03\x00')
            ext = b'\x00\x2b\x00\x02\x03\x04' + b'\x00\x33\x00\x02\x00\x18'
            hrr += len(ext).to_bytes(2, 'big') + ext
            msg = b'\x02' + len(hrr).to_bytes(3, 'big') + hrr
            c.sendall(b'\x16\x03\x03' + len(msg).to_bytes(2, 'big') + msg)
            return b'', False           # CH1 never reaches the server
        if nrec[c] == 1:
            return modify_ch(rec), False
        return rec, False
    # server -> client
    if nrec[s] == 1 and typ == 22:
        if kind == 'tamper-shrand':
            return flip(rec, 5 + 4 + 2 + 31), False
        if kind == 'shver':
            return rec[:9] + b'\x03\x02' + rec[11:], False
        if kind == 'hrr-p256' and b'\x00\x33\x00\x02\x00\x18' in rec:
            return rec.replace(b'\x00\x33\x00\x02\x00\x18', b'\x00\x33\x00\x02\x00\x17'), False
        if kind == 'hrr-x25519' and b'\x00\x33\x00\x02\x00\x18' in rec:
            return rec.replace(b'\x00\x33\x00\x02\x00\x18', b'\x00\x33\x00\x02\x00\x1d'), False
        if kind == 'hrr-p521' and b'\x00\x33\x00\x02\x00\x18' in rec:
            return rec.replace(b'\x00\x33\x00\x02\x00\x18', b'\x00\x33\x00\x02\x00\x19'), False
        if kind == 'trunc-hs':
            return rec[:5 + (len(rec) - 5) // 2], True
    if typ == 20:
        sccs[0] = 1
        return rec, False
    if sccs[0]:                         # encrypted (both TLS 1.2 and 1.3)
        n23[0] += 1
        if n23[0] == arg:
            if kind.startswith('tamper-23'):
                return flip(rec, len(rec) - 20), False
            if kind.startswith('trunc-23'):
                return rec[:5 + (len(rec) - 5) // 2], True
            if kind.startswith('dup-23'):
                return rec + rec, False
            if kind.startswith('drop-23'):
                return b'', False
            if kind.startswith('cut-23'):
                return b'', True
    return rec, False
done = False
while not done:
    r, _, _ = select.select([c, s], [], [], 20)
    if not r: break
    for src in r:
        dst = s if src is c else c
        d = src.recv(65536)
        if not d:
            done = True; break
        buf[src] += d
        while len(buf[src]) >= 5:
            L = 5 + int.from_bytes(buf[src][3:5], 'big')
            if len(buf[src]) < L: break
            rec, buf[src] = buf[src][:L], buf[src][L:]
            out, close = process(src, dst, rec)
            log.append('%s t=%d len=%d' % ('C>S' if src is c else 'S>C', rec[0], len(rec)))
            if out: dst.sendall(out)
            if close:
                done = True; break
        if done: break
c.close(); s.close()
sys.stderr.write(' | '.join(log[:14]) + '\n')
