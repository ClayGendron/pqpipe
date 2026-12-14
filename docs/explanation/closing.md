# Closing a connection

How a TLS connection ends matters: an attacker who can cut a connection
early may be able to make a truncated reply look complete.

## What TLS 1.3 expects

Each side ends its half of the connection with a `close_notify` alert.
It is encrypted and authenticated like data, so an attacker cannot fake
it. A side that receives `close_notify` knows it has received
everything the other side sent. TLS 1.3 allows a half-close: after
sending `close_notify`, a side can still read until the other side
sends its own.

## What pqpipe does

When its standard input ends, pqpipe sends `close_notify` and keeps
reading. This lets a program send a whole request, close the input, and
then read the whole reply, which is how HTTP/1.1 with
`Connection: close` and many other protocols work.

When the server's `close_notify` arrives, pqpipe answers with its own
(if it has not sent it yet) and exits 0.

## The problem: servers that just close TCP

Many large servers, Cloudflare and Google among them, answer a client's
`close_notify` by closing the TCP connection without sending their own.
A strict client would report every such connection as an error, which
would make pqpipe useless with those servers.

So pqpipe accepts a TCP close as the end, **but only after it has sent
its own close_notify**. At that point the client has said "I am done",
and a server that closes is behaving as many do. Before that point, a
TCP close is unexpected and pqpipe reports
`connection closed without close_notify` and exits 1.

This end is not authenticated. An attacker who can cut the TCP
connection after pqpipe's `close_notify` can truncate the reply, and
pqpipe would still exit 0. With `-v` you can see which case it was:

```
pqpipe: closed by the server (close_notify)
pqpipe: closed by the server (TCP close after our close_notify)
```

## What your program should do

Use your protocol's own framing to detect truncation, as browsers do:

- HTTP: check that you received `Content-Length` bytes, or the final
  empty chunk of chunked encoding.
- Your own protocol: send a length or an end marker.

If you need an authenticated end, pass `-s` (so a bare TCP close always
fails with exit status 1), check for the first `-v` line above, or with
the library, wait for `pqpipe_read` to return 0 (which happens only on
a real `close_notify`; a bare TCP close returns `PQPIPE_E_EOF`).
