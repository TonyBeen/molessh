#!/usr/bin/env python3
"""Verify a Windows CMD daemon remains responsive after a PTY client disconnects.

Run on a POSIX client with a configured and trusted Windows daemon, for example:
  python3 windows_pty_disconnect_regression.py -- molessh connect node -m pty
"""

import argparse
import os
import pty
import re
import select
import subprocess
import time


def wait_for(fd, proc, output, predicate, timeout):
    deadline = time.monotonic() + timeout
    while not predicate(output):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("timed out waiting for terminal output")
        if proc.poll() is not None:
            raise RuntimeError("client exited: {}".format(proc.returncode))
        ready, _, _ = select.select([fd], [], [], remaining)
        if ready:
            try:
                chunk = os.read(fd, 65536)
            except OSError as exc:
                raise RuntimeError("terminal closed") from exc
            if not chunk:
                raise RuntimeError("terminal closed")
            output.extend(chunk)


def run_session(command, abort, timeout):
    master, slave = pty.openpty()
    proc = subprocess.Popen(command, stdin=slave, stdout=slave, stderr=slave, close_fds=True)
    os.close(slave)
    output = bytearray()
    try:
        wait_for(master, proc, output, lambda data: b"cmd.exe" in data and b">" in data, timeout)
        output.clear()
        if abort:
            os.write(master, b"for /L %i in (1,1,100000) do @echo __FLOOD_%i\r")
            wait_for(master, proc, output, lambda data: re.search(rb"__FLOOD_100(?:\r|\n|\x1b)", data), timeout)
            proc.kill()
            proc.wait(timeout=timeout)
        else:
            os.write(master, b"echo __AFTER_%USERNAME%__\r")
            wait_for(master, proc, output, lambda data: re.search(rb"__AFTER_[^%\r\n]*__", data), timeout)
            os.write(master, b"exit\r")
            proc.wait(timeout=timeout)
            if proc.returncode != 0:
                raise RuntimeError("client exited: {}".format(proc.returncode))
    except Exception:
        print("terminal tail: " + bytes(output[-2000:]).hex(), flush=True)
        raise
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.wait()
        os.close(master)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--timeout", type=float, default=30)
    parser.add_argument("command", nargs=argparse.REMAINDER, help="client command after --")
    args = parser.parse_args()
    command = args.command[1:] if args.command and args.command[0] == "--" else args.command
    if not command:
        parser.error("supply a client command after --")
    for run in range(1, args.runs + 1):
        run_session(command, abort=True, timeout=args.timeout)
        run_session(command, abort=False, timeout=args.timeout)
        print("disconnect/reconnect {}/{} passed".format(run, args.runs), flush=True)


if __name__ == "__main__":
    main()
