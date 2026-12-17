"""Runs the command-line client on a terminal of its own and types the
password when it asks, as a person would, for tests/cli/password.sh.

    python3 -I tests/cli/tty.py PASSWORD COMMAND...

It prints what the terminal showed, and exits 1 when the client did not
ask, did not log in, or echoed the password.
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
    password = sys.argv[1].encode()
    command = sys.argv[2:]
    pid, fd = pty.fork()
    if pid == 0:
        os.execv(command[0], command)
    out = bytearray()
    read_until(fd, out, lambda o: b"password: " in o, 30)
    asked = b"password: " in out
    if asked:
        os.write(fd, password + b"\n")
    read_until(fd, out, lambda o: False, 30)
    _, wait_status = os.waitpid(pid, 0)
    shown = out.decode(errors="replace")
    print("the terminal showed: " + repr(shown))
    ok = True
    if not asked:
        print("!! the client did not ask for the password")
        ok = False
    if password in out:
        print("!! the terminal echoed the password")
        ok = False
    if "logged in as" not in shown or os.waitstatus_to_exitcode(wait_status) != 0:
        print("!! the client did not log in")
        ok = False
    sys.exit(0 if ok else 1)


main()
