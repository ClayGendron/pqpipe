# Link libpqpipe.a into a C program

Use the library when you would rather not run a separate process. It
gives you the TLS connection; you provide the socket.

## 1. Build or install the library

`make` builds `libpqpipe.a` next to the `pqpipe` command. `make install`
copies it to `/usr/local/lib`, and the header `pqpipe.h` to
`/usr/local/include`.

## 2. Compile and link

Only `pqpipe.h` and `libpqpipe.a` are needed: no BearSSL headers, no
other library. From the source tree, with the example program:

```
$ cc -std=gnu89 -Isrc examples/fetch.c libpqpipe.a -o fetch
$ ./fetch example.com | head -2
fetch: X25519MLKEM768, anchor "SSL.com TLS ECC Root CA 2022"
HTTP/1.1 200 OK
```

After `make install`:

```
$ cc -I/usr/local/include -o fetch examples/fetch.c /usr/local/lib/libpqpipe.a
```

On Solaris your own socket code may need `-lsocket -lnsl`. The library
itself does no networking: it calls only your two callbacks, and reads
`/dev/urandom`.

## 3. Write the program

[`examples/fetch.c`](../../examples/fetch.c) is a complete program in
about 120 lines. The steps:

1. Make a `pqpipe_conn` that is zeroed and not on the stack (it is about
   49 KB): `static pqpipe_conn conn;`.
2. Write two callbacks that read and write your socket.
3. Make a trust store: `pqpipe_trust_new(1)` for the embedded roots,
   then `pqpipe_trust_add_pem_file` for more.
4. Connect a TCP socket yourself.
5. Call `pqpipe_handshake(&conn, host, rd, wr, &fd, trust, time(NULL))`.
   Check `conn.info.group` if you require post-quantum key exchange.
6. Send with `pqpipe_write` and `pqpipe_flush`.
7. Receive with `pqpipe_read` until it returns 0 (the server's
   close_notify) or an error.
8. Call `pqpipe_close_notify`, close the socket, and free the trust
   store.

Every function and code is in the [library reference](../reference/library.md),
including non-blocking reads for `select()` loops.

## If your program already links BearSSL

`libpqpipe.a` contains the parts of BearSSL 0.6 it uses (`br_*`
symbols). Link only one BearSSL, of version 0.6, or the linker will
report duplicate symbols.
