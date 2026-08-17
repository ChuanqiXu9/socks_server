import socket
import struct
import subprocess
import threading
import time
from pathlib import Path

from shadowsocks.cryptor import Cryptor


PROJECT_ROOT = Path(__file__).resolve().parents[1]
SERVER_BINARY = PROJECT_ROOT / "build" / "bin" / "socks_server"


def reserve_tcp_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_for_server(process, port):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if process.poll() is not None:
            output, _ = process.communicate()
            raise RuntimeError(f"socks_server exited early:\n{output}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                return
        except OSError:
            time.sleep(0.05)
    raise TimeoutError("socks_server did not start within 5 seconds")


def test_chacha20_ietf_fragmented_stream(tmp_path):
    target = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    target.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    target.bind(("127.0.0.1", 0))
    target.listen(1)
    target_port = target.getsockname()[1]

    def echo_server():
        connection, _ = target.accept()
        with connection:
            while True:
                data = connection.recv(4096)
                if not data:
                    return
                connection.sendall(data)

    echo_thread = threading.Thread(target=echo_server, daemon=True)
    echo_thread.start()

    server_port = reserve_tcp_port()
    process = subprocess.Popen(
        [
            str(SERVER_BINARY),
            "--host",
            "127.0.0.1",
            "--port",
            str(server_port),
            "--encryption_method",
            "CHACHA20-IETF",
            "--password",
            "test123",
            "--max_threads",
            "4",
            "--log_file",
            str(tmp_path / "socks_server.log"),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )

    try:
        wait_for_server(process, server_port)

        encryptor = Cryptor("test123", "chacha20-ietf")
        decryptor = Cryptor("test123", "chacha20-ietf")
        payload_parts = [b"A", bytes(range(63)), bytes(range(65))]
        expected = b"".join(payload_parts)

        with socket.create_connection(("127.0.0.1", server_port), timeout=3) as client:
            client.settimeout(3)
            address = b"\x01" + socket.inet_aton("127.0.0.1")
            address += struct.pack(">H", target_port)
            client.sendall(encryptor.encrypt(address))

            # Keep the address and payload in separate server recv() calls,
            # then cross multiple non-aligned ChaCha20 block boundaries.
            time.sleep(0.1)
            for payload in payload_parts:
                client.sendall(encryptor.encrypt(payload))
                time.sleep(0.05)

            received = b""
            while len(received) < len(expected):
                encrypted = client.recv(37)
                assert encrypted, "server closed before echoing all data"
                received += decryptor.decrypt(encrypted)

        assert received == expected
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)
        target.close()
        echo_thread.join(timeout=1)
