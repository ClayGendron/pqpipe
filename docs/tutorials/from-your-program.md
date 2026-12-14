# Use pqpipe from your program

In this tutorial you use the `pqpipe` command as the TLS layer of
another program, the way CodeOSX does. You start with a shell script,
then build a small C program that runs pqpipe, waits for the handshake,
sends a request and reads the reply. It takes about fifteen minutes.

You need the pqpipe source tree, built with `make`, as at the end of
[Your first post-quantum connection](first-connection.md). Run the
commands from that directory.

## 1. pqpipe in a pipeline

Any program that can write to a pipe and read from one can use pqpipe.
In a shell script, put the request on pqpipe's input and read the reply
from its output:

```
$ printf 'GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n' | ./pqpipe example.com | head -1
HTTP/1.1 200 OK
```

The script sends everything before it knows whether the connection is
post-quantum, or even whether the handshake worked. For most programs
that is not good enough. The next steps fix it.

## 2. Know when the handshake is done

With `-v`, pqpipe prints this line on standard error once the handshake
has succeeded, and before it passes on any data:

```
pqpipe: TLS 1.3, TLS_CHACHA20_POLY1305_SHA256, group X25519MLKEM768 (0x11ec)
```

A program can wait for that line, check the group, and only then send
its request. If pqpipe fails instead, it prints one error line and
exits, and the line never comes. No other line pqpipe prints contains
` TLS 1.3, `, so the test is simple: wait for a complete line that
contains it.

## 3. Build the example program

`examples/spawn.c` does exactly that in C. It starts pqpipe with three
pipes, waits for the line, sends an HTTP request, closes pqpipe's input
and prints the reply. Build it:

```
$ cc -o spawn examples/spawn.c
```

Run it with the path of pqpipe and a server:

```
$ ./spawn ./pqpipe example.com
spawn: handshake done: TLS 1.3, TLS_CHACHA20_POLY1305_SHA256, group X25519MLKEM768 (0x11ec)
HTTP/1.1 200 OK
Date: Sun, 13 Dec 2026 20:52:57 GMT
Content-Type: text/html; charset=utf-8
Transfer-Encoding: chunked
...
0

spawn: pqpipe exit 0: pqpipe: closed by the server (TCP close after our close_notify)
```

The first line is the handshake report. Then comes the server's reply,
and last pqpipe's exit status 0, which means the session ended cleanly.

## 4. See a failure

Now a server whose certificate fails verification:

```
$ ./spawn ./pqpipe expired.x2.test-certs.letsencrypt.org
spawn: pqpipe failed (exit 1): pqpipe: expired.x2.test-certs.letsencrypt.org:443: certificate expired or not yet valid (check the system clock)
```

The handshake line never came. spawn read pqpipe's error line instead,
and sent nothing to the server.

## 5. Read the code

Open `examples/spawn.c`. It is about 160 lines. Look for these parts:

1. `main` makes three pipes and forks. The child connects them to its
   standard input, output and error, and runs
   `pqpipe -v HOST`.
2. `wait_handshake` reads pqpipe's standard error until a complete line
   contains ` TLS 1.3, `, or until pqpipe exits.
3. After the handshake, `main` writes the request to pqpipe's input and
   closes it. pqpipe sends the request, then a close_notify, which tells
   the server that no more data is coming.
4. `main` copies pqpipe's output to its own until the server closes,
   then reads the exit status with `waitpid`.

Exit status 0 is the only clean end. Anything else means the reply may
be incomplete.

## What you did

You used pqpipe as the TLS layer of a shell script and of a C program,
and learnt the one rule that matters: wait for the ` TLS 1.3, ` line
before you send.

Next:

- [CLI reference](../reference/cli.md): every option, line and exit
  status.
- [CodeOSX interface](../reference/codeosx-interface.md): the parts of
  this behaviour that are guaranteed.
- [Link libpqpipe.a into a C program](../how-to/link-the-library.md),
  if you would rather not run a second process.
