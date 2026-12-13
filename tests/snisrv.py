# snisrv.py PORT PKIDIR : test HTTPS server for tests/pki_matrix.sh. Picks the
# chain by SNI (<name>.test -> chain_<name>.pem), answers one request with a
# 186-byte HTTP 401 response, then closes TCP without close_notify.
import socket, ssl, sys, threading, os
port, pki = int(sys.argv[1]), sys.argv[2]
ctxs = {}
def mk(name):
    if name in ctxs: return ctxs[name]
    ch = os.path.join(pki, 'chain_%s.pem' % name)
    key = os.path.join(pki, '%s.key' % name)
    if not os.path.exists(ch): return None
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    try:
        c.set_ciphers('DEFAULT:@SECLEVEL=0')
    except ssl.SSLError:
        pass
    c.load_cert_chain(ch, key)
    ctxs[name] = c
    return c
def pick(sslobj, sni, ctx):
    if not sni: return
    label = sni.split('.')
    name = 'wild' if sni.endswith('wild.test') else label[0]
    c = mk(name)
    if c: sslobj.context = c
base = mk('good')
base.sni_callback = pick
body = b'{"type":"error","error":{"type":"authentication_error","message":"local test server"}}'
resp = b'HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s' % (len(body), body)
def handle(cn):
    try:
        s = base.wrap_socket(cn, server_side=True)
        data = b''
        while b'\r\n\r\n' not in data:
            d = s.recv(4096)
            if not d: break
            data += d
        s.sendall(resp); s.close()
    except Exception as e:
        cn.close()
ls = socket.socket(); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
ls.bind(('127.0.0.1', port)); ls.listen(32)
while True:
    cn, _ = ls.accept()
    threading.Thread(target=handle, args=(cn,), daemon=True).start()
