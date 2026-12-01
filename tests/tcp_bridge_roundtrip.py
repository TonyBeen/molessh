#!/usr/bin/env python3
"""Check binary transparency through a running daemon's TCP bridge."""

import argparse
import socket
import subprocess
import threading


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("client")
    parser.add_argument("peer")
    parser.add_argument("--bytes", type=int, default=2 * 1024 * 1024)
    parser.add_argument("--timeout", type=float, default=60)
    parser.add_argument("--wait-eof", action="store_true", help="wait for client EOF before replying")
    parser.add_argument("--client-arg", action="append", default=[], help="additional proxy argument")
    args = parser.parse_args()

    payload = (bytes(range(256)) * ((args.bytes + 255) // 256))[:args.bytes]
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    server.settimeout(args.timeout)
    port = server.getsockname()[1]
    errors = []
    received = bytearray()

    def echo():
        try:
            conn, _ = server.accept()
            with conn:
                conn.settimeout(args.timeout)
                data = bytearray()
                while len(data) < len(payload):
                    chunk = conn.recv(min(65536, len(payload) - len(data)))
                    if not chunk:
                        raise RuntimeError("TCP bridge closed before upload completed")
                    data.extend(chunk)
                if data != payload:
                    raise RuntimeError("TCP bridge changed uploaded bytes")
                if args.wait_eof and conn.recv(1) != b"":
                    raise RuntimeError("expected EOF after uploaded bytes")
                conn.sendall(data)
                conn.shutdown(socket.SHUT_WR)
        except Exception as exc:
            errors.append(exc)
        finally:
            server.close()

    thread = threading.Thread(target=echo, daemon=True)
    thread.start()
    proc = subprocess.Popen(
        [args.client, "proxy", args.peer, "--no-upnp", "-p", str(port)] + args.client_arg,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )

    def write_payload():
        try:
            proc.stdin.write(payload)
            proc.stdin.close()
        except Exception as exc:
            errors.append(exc)

    def read_payload():
        try:
            while len(received) < len(payload):
                chunk = proc.stdout.read(min(65536, len(payload) - len(received)))
                if not chunk:
                    break
                received.extend(chunk)
        except Exception as exc:
            errors.append(exc)

    writer = threading.Thread(target=write_payload, daemon=True)
    reader = threading.Thread(target=read_payload, daemon=True)
    writer.start()
    reader.start()
    try:
        writer.join(args.timeout)
        reader.join(args.timeout)
        thread.join(args.timeout)
        if writer.is_alive() or reader.is_alive() or thread.is_alive():
            raise TimeoutError("binary bridge did not finish")
        if errors:
            raise RuntimeError(str(errors[0]))
        if received != payload:
            raise RuntimeError("TCP bridge changed downloaded bytes: received {} of {}".format(
                len(received), len(payload)))
        proc.wait(timeout=args.timeout)
        if proc.returncode != 0:
            raise RuntimeError("proxy exited with code {}".format(proc.returncode))
        print("Binary bridge passed: {} bytes each direction".format(len(payload)))
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.wait()


if __name__ == "__main__":
    main()
