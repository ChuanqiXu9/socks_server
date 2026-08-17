import socket
import struct
import subprocess
import threading
import time
from pathlib import Path

import pytest
from shadowsocks.cryptor import Cryptor, decrypt_all, encrypt_all


PROJECT_ROOT = Path(__file__).resolve().parents[1]
SERVER_BINARY = PROJECT_ROOT / "build" / "bin" / "socks_server"
METHOD = "chacha20-ietf-poly1305"
PASSWORD = "test123"
PASSWORD_BYTES = PASSWORD.encode()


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


@pytest.fixture(scope="module")
def poly1305_server(tmp_path_factory):
    port = reserve_tcp_port()
    log_dir = tmp_path_factory.mktemp("chacha20_ietf_poly1305")
    process = subprocess.Popen(
        [
            str(SERVER_BINARY),
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--encryption_method",
            "CHACHA20-IETF-POLY1305",
            "--password",
            PASSWORD,
            "--max_threads",
            "4",
            "--log_file",
            str(log_dir / "socks_server.log"),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    wait_for_server(process, port)
    yield process, port
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=5)


def send_fragmented(sock, data, fragment_sizes):
    offset = 0
    index = 0
    while offset < len(data):
        size = fragment_sizes[index % len(fragment_sizes)]
        sock.sendall(data[offset : offset + size])
        offset += size
        index += 1
        time.sleep(0.01)


def make_ipv4_address(port):
    return b"\x01" + socket.inet_aton("127.0.0.1") + struct.pack(">H", port)


def receive_plaintext(client, decryptor, expected_size):
    received = b""
    initial_ciphertext = b""
    decipher_started = False

    while len(received) < expected_size:
        encrypted = client.recv(4096)
        assert encrypted, "server closed before returning all data"

        if not decipher_started:
            initial_ciphertext += encrypted
            if len(initial_ciphertext) < 32:
                continue
            received += decryptor.decrypt(initial_ciphertext)
            decipher_started = True
        else:
            received += decryptor.decrypt(encrypted)

    return received


def roundtrip_payload(server_port, payload):
    target = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    target.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    target.bind(("127.0.0.1", 0))
    target.listen(1)
    target_connected = threading.Event()
    target_closed = threading.Event()

    def echo_server():
        connection, _ = target.accept()
        target_connected.set()
        with connection:
            while True:
                data = connection.recv(4096)
                if not data:
                    target_closed.set()
                    return
                connection.sendall(data)

    echo_thread = threading.Thread(target=echo_server, daemon=True)
    echo_thread.start()

    try:
        encryptor = Cryptor(PASSWORD, METHOD)
        decryptor = Cryptor(PASSWORD, METHOD)
        with socket.create_connection(("127.0.0.1", server_port), timeout=3) as client:
            client.settimeout(15)
            client.sendall(
                encryptor.encrypt(make_ipv4_address(target.getsockname()[1]))
            )
            assert target_connected.wait(3), "server did not connect to target"

            if not payload:
                client.shutdown(socket.SHUT_WR)
                assert target_closed.wait(3), "empty stream did not close cleanly"
                return b""

            encrypted_payload = encryptor.encrypt(payload)
            send_errors = []

            def send_payload():
                try:
                    client.sendall(encrypted_payload)
                except Exception as error:
                    send_errors.append(error)

            sender = threading.Thread(target=send_payload)
            sender.start()
            received = receive_plaintext(client, decryptor, len(payload))
            sender.join(timeout=15)
            assert not sender.is_alive(), "payload sender did not finish"
            assert not send_errors
            return received
    finally:
        target.close()
        echo_thread.join(timeout=1)


def assert_request_rejected(process, server_port, target, packet):
    with socket.create_connection(("127.0.0.1", server_port), timeout=3) as client:
        client.settimeout(2)
        client.sendall(packet)
        client.shutdown(socket.SHUT_WR)
        assert client.recv(1) == b""

    target.settimeout(0.3)
    with pytest.raises(socket.timeout):
        target.accept()
    assert process.poll() is None, "invalid request terminated the server"


def test_poly1305_fragmented_tcp_stream(poly1305_server):
    _, server_port = poly1305_server
    target = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    target.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    target.bind(("127.0.0.1", 0))
    target.listen(1)
    target_port = target.getsockname()[1]
    target_connected = threading.Event()

    def echo_server():
        connection, _ = target.accept()
        target_connected.set()
        with connection:
            while True:
                data = connection.recv(4096)
                if not data:
                    return
                connection.sendall(data)

    echo_thread = threading.Thread(target=echo_server, daemon=True)
    echo_thread.start()

    try:
        encryptor = Cryptor(PASSWORD, METHOD)
        decryptor = Cryptor(PASSWORD, METHOD)
        address = make_ipv4_address(target_port)

        with socket.create_connection(("127.0.0.1", server_port), timeout=3) as client:
            client.settimeout(5)

            # Split the 32-byte salt and first authenticated chunk across many
            # TCP writes. The receiver must buffer until both are complete.
            send_fragmented(client, encryptor.encrypt(address), (1, 2, 5, 11))
            assert target_connected.wait(3), "server did not parse fragmented address"

            payload_parts = [b"A", bytes(range(63)), bytes(range(65)), b"Z" * 20000]
            expected = b"".join(payload_parts)
            for payload in payload_parts:
                send_fragmented(client, encryptor.encrypt(payload), (3, 17, 31, 127))

            received = b""
            while len(received) < len(expected):
                encrypted = client.recv(4096)
                assert encrypted, "server closed before echoing all data"
                received += decryptor.decrypt(encrypted)

        assert received == expected
    finally:
        target.close()
        echo_thread.join(timeout=1)


@pytest.mark.parametrize(
    "payload_size",
    [0, 16382, 16383, 16384, 16385, 2 * 1024 * 1024],
    ids=["empty", "chunk-1", "chunk-max", "chunk-max+1", "chunk-max+2", "2MiB"],
)
def test_poly1305_exact_chunk_boundaries(poly1305_server, payload_size):
    _, server_port = poly1305_server
    pattern = bytes(range(251))
    payload = (pattern * ((payload_size + len(pattern) - 1) // len(pattern)))[
        :payload_size
    ]
    assert roundtrip_payload(server_port, payload) == payload


def test_poly1305_rejects_tampered_tcp_chunk(poly1305_server):
    process, server_port = poly1305_server
    target = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    target.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    target.bind(("127.0.0.1", 0))
    target.listen(1)
    target.settimeout(0.5)

    try:
        address = make_ipv4_address(target.getsockname()[1])
        encrypted = bytearray(Cryptor(PASSWORD, METHOD).encrypt(address))
        encrypted[-1] ^= 0x01

        with socket.create_connection(("127.0.0.1", server_port), timeout=3) as client:
            client.settimeout(2)
            client.sendall(encrypted)
            client.shutdown(socket.SHUT_WR)
            assert client.recv(1) == b""

        with pytest.raises(socket.timeout):
            target.accept()
        assert process.poll() is None, "tampered client terminated the server"
    finally:
        target.close()


@pytest.mark.parametrize(
    "invalid_case",
    [
        "wrong-password",
        "truncated-salt",
        "truncated-length-block",
        "truncated-payload-tag",
        "corrupted-length-tag",
        "oversized-authenticated-length",
    ],
)
def test_poly1305_rejects_invalid_handshakes(poly1305_server, invalid_case):
    process, server_port = poly1305_server
    target = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    target.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    target.bind(("127.0.0.1", 0))
    target.listen(1)

    try:
        address = make_ipv4_address(target.getsockname()[1])

        if invalid_case == "wrong-password":
            packet = Cryptor("wrong-password", METHOD).encrypt(address)
        else:
            encryptor = Cryptor(PASSWORD, METHOD)
            packet = encryptor.encrypt(address)

            if invalid_case == "truncated-salt":
                packet = packet[:31]
            elif invalid_case == "truncated-length-block":
                packet = packet[: 32 + 10]
            elif invalid_case == "truncated-payload-tag":
                packet = packet[:-3]
            elif invalid_case == "corrupted-length-tag":
                packet = bytearray(packet)
                packet[32 + 2 + 7] ^= 0x01
            elif invalid_case == "oversized-authenticated-length":
                packet = encryptor.cipher_iv
                packet += encryptor.cipher.aead_encrypt(struct.pack(">H", 0x4000))

        assert_request_rejected(process, server_port, target, packet)
    finally:
        target.close()


def test_poly1305_client_disconnect_after_handshake(poly1305_server):
    process, server_port = poly1305_server
    target = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    target.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    target.bind(("127.0.0.1", 0))
    target.listen(1)
    target.settimeout(3)

    try:
        with socket.create_connection(("127.0.0.1", server_port), timeout=3) as client:
            client.sendall(
                Cryptor(PASSWORD, METHOD).encrypt(
                    make_ipv4_address(target.getsockname()[1])
                )
            )
            connection, _ = target.accept()

        with connection:
            connection.settimeout(3)
            assert connection.recv(1) == b""
        assert process.poll() is None
    finally:
        target.close()


def test_poly1305_udp_roundtrip_and_authentication(poly1305_server):
    _, server_port = poly1305_server
    target = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    target.bind(("127.0.0.1", 0))
    target.settimeout(3)
    target_port = target.getsockname()[1]

    def echo_server():
        for _ in range(2):
            data, address = target.recvfrom(65535)
            target.sendto(data, address)

    echo_thread = threading.Thread(target=echo_server, daemon=True)
    echo_thread.start()

    client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    client.settimeout(3)
    address = make_ipv4_address(target_port)
    payload = b"authenticated UDP payload"
    plaintext = address + payload

    try:
        packets = [encrypt_all(PASSWORD_BYTES, METHOD, plaintext) for _ in range(2)]
        assert packets[0][:32] != packets[1][:32], "UDP salt must be unique"

        response_salts = []
        for packet in packets:
            client.sendto(packet, ("127.0.0.1", server_port))
            response, _ = client.recvfrom(65535)
            decrypted, _, _ = decrypt_all(PASSWORD_BYTES, METHOD, response)
            assert decrypted.endswith(payload)
            response_salts.append(response[:32])

        assert response_salts[0] != response_salts[1]

        tampered = bytearray(encrypt_all(PASSWORD_BYTES, METHOD, plaintext))
        tampered[-1] ^= 0x01
        client.sendto(tampered, ("127.0.0.1", server_port))
        client.settimeout(0.5)
        with pytest.raises(socket.timeout):
            client.recvfrom(65535)
    finally:
        client.close()
        target.close()
        echo_thread.join(timeout=1)
