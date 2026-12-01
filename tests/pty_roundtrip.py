#!/usr/bin/env python3
"""Exercise an interactive PTY session against a running Windows CMD daemon."""

import argparse
import errno
import os
import pty
import select
import subprocess
import time


def read_until(fd, predicate, deadline, output):
    while not predicate(output):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("timed out waiting for terminal output")
        ready, _, _ = select.select([fd], [], [], remaining)
        if not ready:
            raise TimeoutError("timed out waiting for terminal output")
        try:
            data = os.read(fd, 65536)
        except OSError as exc:
            if exc.errno == errno.EIO:
                data = b""
            else:
                raise
        if not data:
            raise RuntimeError("terminal closed before expected output")
        output.extend(data)


def run_once(client, peer, timeout):
    master, slave = pty.openpty()
    proc = subprocess.Popen(
        [client, "connect", peer, "-m", "pty", "--no-upnp"],
        stdin=slave, stdout=slave, stderr=slave, close_fds=True,
    )
    os.close(slave)
    output = bytearray()
    marker = "MOLE_\u4e2d\u6587_\u8de8\u5e73\u53f0".encode("utf-8")
    deadline = time.monotonic() + timeout
    try:
        read_until(master, lambda data: b"cmd.exe" in data and b">" in data, deadline, output)
        output.clear()
        os.write(master, b"echo " + marker + b"\r")
        read_until(master, lambda data: data.count(marker) >= 2, deadline, output)
        os.write(master, b"exit\r")
        while proc.poll() is None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("client did not exit after shell exit")
            ready, _, _ = select.select([master], [], [], min(remaining, 0.2))
            if ready:
                try:
                    chunk = os.read(master, 65536)
                except OSError as exc:
                    if exc.errno != errno.EIO:
                        raise
                    chunk = b""
                if chunk:
                    output.extend(chunk)
        if proc.returncode != 0:
            raise RuntimeError("client exited with code {}".format(proc.returncode))
    except Exception:
        print(output.decode("utf-8", errors="replace"))
        raise
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.wait()
        os.close(master)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("client")
    parser.add_argument("peer")
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--timeout", type=float, default=30)
    args = parser.parse_args()
    for run in range(args.runs):
        run_once(args.client, args.peer, args.timeout)
        print("PTY round trip {}/{} passed".format(run + 1, args.runs), flush=True)


if __name__ == "__main__":
    main()
