"""Runs the command-line client on a terminal of its own and types a
secret when it asks, as a person would, for tests/cli/password.sh and
tests/cli/secrets.sh.

    python3 -I tests/cli/tty.py [--prompt TEXT] [--expect TEXT] SECRET COMMAND...

The client asks with TEXT, "password: " unless --prompt says otherwise,
and shows the --expect TEXT, "logged in as" unless it says otherwise, once
it took the secret. It prints what the terminal showed, and exits 1 when
the client did not ask, did not succeed, or echoed the secret.
"""

import os
import pty
import select
import sys
import time


def read_until(fd, out, done, seconds):
    """Reads from fd into out until done(out) or the time passes or the
    terminal closes. Returns whether the terminal is still open."""
    deadline = time.monotonic() + seconds
    while not done(out) and time.monotonic() < deadline:
        ready, _, _ = select.select([fd], [], [], 0.1)
        if not ready:
            continue
        try:
            chunk = os.read(fd, 4096)
        except OSError:
            return False
        if not chunk:
            return False
        out.extend(chunk)
    return True


def main():
    args = sys.argv[1:]
    prompt = b"password: "
    success = "logged in as"
    while args and args[0] in ("--prompt", "--expect"):
        if args[0] == "--prompt":
            prompt = args[1].encode()
        else:
            success = args[1]
        args = args[2:]
    secret = args[0].encode()
    command = args[1:]
    pid, fd = pty.fork()
    if pid == 0:
        os.execv(command[0], command)
    out = bytearray()
    read_until(fd, out, lambda o: prompt in o, 30)
    asked = prompt in out
    if asked:
        os.write(fd, secret + b"\n")
    read_until(fd, out, lambda o: False, 30)
    _, wait_status = os.waitpid(pid, 0)
    shown = out.decode(errors="replace")
    print("the terminal showed: " + repr(shown))
    ok = True
    if not asked:
        print("!! the client did not ask for the secret")
        ok = False
    if secret in out:
        print("!! the terminal echoed the secret")
        ok = False
    if success not in shown or os.waitstatus_to_exitcode(wait_status) != 0:
        print("!! the client did not show " + repr(success))
        ok = False
    sys.exit(0 if ok else 1)


main()
