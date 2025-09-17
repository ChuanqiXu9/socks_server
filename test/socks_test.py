#!/usr/bin/env python3
# Enable socks_server first: socks_server --port 8388 --encryption_method aes-256-gcm --password test123
# Enable shadowsocks client: shadowsocks/local.py -s 127.0.0.1  -p 8388 -m aes-256-gcm -b 127.0.0.1 -l 1080 -k test123
"""
Encrypted Shadowsocks server end-to-end test script
Reference implementation of shadowsocks encryption protocol
"""

import socket
import struct
import hashlib
import os
import sys
import time
import threading
from typing import Optional, Tuple, List
import subprocess
import signal
import psutil
import pytest
import pytest
import socks  # For SOCKS proxy support

# Color definitions
class Colors:
    """ANSI color codes"""
    RED = '\033[91m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    BLUE = '\033[94m'
    MAGENTA = '\033[95m'
    CYAN = '\033[96m'
    WHITE = '\033[97m'
    BOLD = '\033[1m'
    UNDERLINE = '\033[4m'
    END = '\033[0m'  # Reset color

def color_print(text: str, color: str = Colors.WHITE, bold: bool = False) -> None:
    """Print function with color"""
    style = Colors.BOLD if bold else ''
    print(f"{style}{color}{text}{Colors.END}")

def success_print(text: str) -> None:
    """Success message print (green)"""
    color_print(f"[+] {text}", Colors.GREEN, bold=True)

def error_print(text: str) -> None:
    """Error message print (red)"""
    color_print(f"[-] {text}", Colors.RED, bold=True)

def warning_print(text: str) -> None:
    """Warning message print (yellow)"""
    color_print(f"[!] {text}", Colors.YELLOW, bold=True)

def info_print(text: str) -> None:
    """Info print (blue)"""
    color_print(f"[*] {text}", Colors.BLUE)

try:
    from shadowsocks.cryptor import Cryptor
    from shadowsocks import common
except ImportError:
    raise RuntimeError("Warning: Cannot import shadowsocks modules. Some tests may be skipped.")

from http.server import HTTPServer, BaseHTTPRequestHandler
# Import UDP echo server
from udp_echo_server import UDPEchoServer

server_port = 8388
test_password = 'test123'

# --- 1. Custom request handler ---
class EchoRequestHandler(BaseHTTPRequestHandler):
    """
    A handler that processes GET requests.
    It collects all information from the request and returns it formatted as a response.
    """
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        # Parse query parameters
        from urllib.parse import urlparse, parse_qs
        parsed_url = urlparse(self.path)
        query_params = parse_qs(parsed_url.query)
        
        # Get size parameter, default to 1024
        size = int(query_params.get('size', [1024])[0])
        
        # Generate random data of specified length
        import random
        import string
        response_body = ''.join(random.choices(string.ascii_letters + string.digits, k=size))
        
        # Encode string to byte stream, ready to send
        encoded_body = response_body.encode('utf-8')

        # --- Step B: Send HTTP response ---
        # 1. Send 200 OK status code
        self.send_response(200)

        # 2. Send response headers
        #   - Content-Type tells the browser this is a plain text file
        #   - Content-Length is required, tells the browser how big the response body is
        self.send_header('Content-Type', 'text/plain; charset=utf-8')
        self.send_header('Content-Length', str(len(encoded_body)))
        
        # 3. End header sending (send an empty line)
        self.end_headers()

        # 4. Send response body
        self.wfile.write(encoded_body)

def is_ipv4(ip_str):
    try:
        socket.inet_aton(ip_str)
        return True
    except socket.error:
        return False

class ShadowsocksClient:
    """Shadowsocks client implementation"""
    
    def __init__(self, host: str, port: int, encryption_method: str = None, encryption_password: str = None):
        self.host = host
        self.port = port
        self.encryption_method = encryption_method
        self.encryption_password = encryption_password
        self.encryptor = None
        self.decryptor = None
        
        # Initialize encryptor
        if encryption_method and encryption_password:
            self.encryptor = Cryptor(encryption_password, encryption_method)
            self.decryptor = Cryptor(encryption_password, encryption_method)

    def connect(self, timeout: int = 10) -> bool:
        """Connect to Shadowsocks server"""
        try:
            self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.socket.settimeout(timeout)
            
            info_print(f"Connecting to Shadowsocks server {self.host}:{self.port}...")
            self.socket.connect((self.host, self.port))
            success_print(f"Connected to {self.host}:{self.port}")
            
            return True
            
        except Exception as e:
            error_print(f"Connection failed: {e}")
            return False
    
    def connect_to_target(self, target_host: str, target_port: int) -> bool:
        """Connect to target server through Shadowsocks proxy"""
        try:
            # 1. Prepare connection request (shadowsocks protocol: direct target address)
            request = b''
            
            # Add target address
            if is_ipv4(target_host):  # IPv4
                request += b'\x01'  # IPv4 address type
                request += socket.inet_aton(target_host)
            else:  # Domain name
                request += b'\x03'  # Domain name
                request += bytes([len(target_host)]) + target_host.encode()
            
            # Add target port
            request += struct.pack('>H', target_port)
            
            # 2. Encrypt connection request
            if self.encryptor:
                # shadowsocks protocol: first send salt (iv), then send encrypted data
                encrypted_request = self.encryptor.encrypt(request)
                info_print(f"Sending encrypted connect request to {target_host}:{target_port} ({len(encrypted_request)} bytes)...")
            else:
                encrypted_request = request
                info_print(f"Sending unencrypted connect request to {target_host}:{target_port}...")
            
            # 3. Send connection request
            self.socket.sendall(encrypted_request)
            
            success_print(f"Successfully sent connect request to {target_host}:{target_port} through Shadowsocks proxy")
            return True
                
        except Exception as e:
            error_print(f"Connect to target failed: {e}")
            return False
    
    def send_encrypted_data(self, data: bytes) -> bool:
        """Send encrypted data"""
        try:
            if self.encryptor:
                encrypted_data = self.encryptor.encrypt(data)
                self.socket.sendall(encrypted_data)
                info_print(f"Sent {len(data)} bytes of data (encrypted to {len(encrypted_data)} bytes)")
            else:
                self.socket.sendall(data)
                info_print(f"Sent {len(data)} bytes of data (unencrypted)")
            return True
        except Exception as e:
            error_print(f"Failed to send data: {e}")
            return False
    
    def receive_encrypted_data(self, size: int = 1024) -> bytes:
        """Receive and decrypt data"""
        try:
            encrypted_data = self.socket.recv(size)
            if not encrypted_data:
                info_print("No data received (connection closed)")
                return b''
            
            if self.decryptor:
                decrypted_data = self.decryptor.decrypt(encrypted_data)
                info_print(f"Received {len(encrypted_data)} bytes (decrypted to {len(decrypted_data)} bytes)")
                return decrypted_data
            else:
                info_print(f"Received {len(encrypted_data)} bytes (unencrypted)")
                return encrypted_data
        except socket.timeout:
            info_print("Receive timeout")
            return b''
        except Exception as e:
            error_print(f"Failed to receive data: {e}")
            return b''
    
    def close(self):
        """Close connection"""
        if hasattr(self, 'socket'):
            self.socket.close()

class ShadowsocksServer:
    """Shadowsocks server process manager"""
    
    def __init__(self, port: int = 1080, encryption_method: str = None, encryption_password: str = None):
        self.port = port
        self.encryption_method = encryption_method
        self.encryption_password = encryption_password
        self.process = None
    
    def start(self, max_retries: int = 3) -> bool:
        """Start Shadowsocks server with retry mechanism"""
        host = 'locahost'
        for attempt in range(max_retries):
            try:                
                # Build command - use new parameter format
                cmd = ['./build/bin/socks_server']
                
                # Add parameters
                cmd.extend(['--port', str(self.port)])
                
                if self.encryption_method:
                    cmd.extend(['--encryption_method', self.encryption_method])
                    cmd.extend(['--password', self.encryption_password or ''])
                
                info_print(f"Starting Shadowsocks server (attempt {attempt + 1}/{max_retries}): {' '.join(cmd)}")
                
                # Start process
                self.process = subprocess.Popen(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    cwd='/home/chuanqi.xcq/socks/socks'
                )
                
                # Wait for server to start
                time.sleep(2)

                return True
                        
            except Exception as e:
                error_print(f"Failed to start Shadowsocks server (attempt {attempt + 1}/{max_retries}): {e}")
                if attempt < max_retries - 1:
                    info_print(f"Retrying server startup (attempt {attempt + 2}/{max_retries})...")
                    time.sleep(2)
                    continue
                else:
                    return False
        
        return False
    
    def stop(self):
        """Stop Shadowsocks server"""
        if self.process:
            try:
                info_print(f"Stopping Shadowsocks server (PID: {self.process.pid})...")
                self.process.terminate()
                self.process.wait(timeout=5)
                success_print("Shadowsocks server stopped gracefully")
            except subprocess.TimeoutExpired:
                warning_print("Server did not respond to termination signal, force killing...")
                self.process.kill()
                self.process.wait(timeout=2)
                success_print("Shadowsocks server force killed")
            except Exception as e:
                error_print(f"Error stopping Shadowsocks server: {e}")
            finally:
                self.process = None

# Pytest test functions
def test_basic_encrypted_shadowsocks():
    """Test basic encrypted Shadowsocks functionality"""
    info_print("Testing basic encrypted Shadowsocks functionality")

    # Create encrypted client
    client = ShadowsocksClient(
        host='127.0.0.1',
        port=server_port,
        encryption_method='aes-256-gcm',
        encryption_password=test_password
    )
    
    # Test connection
    assert client.connect(), "Client connection failed. Need to start server: socks_server --port server_port --encryption_method aes-256-gcm --password test123"
    success_print("Client connection successful")
    
    # Test connection to target server
    assert client.connect_to_target('baidu.com', 80), "Failed to connect to target server through proxy"
    success_print("Successfully connected to target server through proxy")
    
    # Test data sending
    test_data = b'GET / HTTP/1.1\r\nHost: baidu.com\r\n\r\n'
    assert client.send_encrypted_data(test_data), "Failed to send data"
    success_print("Data sent successfully")
    
    # Receive response
    response = client.receive_encrypted_data(1024)
    assert response, "No response received"
    success_print(f"Successfully received response ({len(response)} bytes)")
    info_print(f"Response preview: {response[:100].decode('utf-8', errors='ignore')}")
    
    client.close()
    success_print("Basic encrypted Shadowsocks test passed")


def test_performance():
    """Test performance"""
    info_print("Testing performance")
    
    server_address = ('localhost', 27777)
    
    # Create HTTP server
    httpd = HTTPServer(server_address, EchoRequestHandler)

    server_thread = threading.Thread(target=httpd.serve_forever)
    server_thread.daemon = True
    server_thread.start() # Start thread
    
    print(f"HTTP echo server is running in background thread on port {server_address[1]}...")
    
    try:
        client = ShadowsocksClient(
            host='127.0.0.1',
            port=server_port,
            encryption_method='aes-256-gcm',
            encryption_password=test_password
        )

        assert client.connect(), "Performance test client connection failed. Need to start server: socks_server --port server_port --encryption_method aes-256-gcm --password test123"

        assert client.connect_to_target(server_address[0], server_address[1]), "Performance test client failed to connect to echo server"

        # Test different data sizes
        test_sizes = [1024, 10240, 102400, 1024000]  # 1KB, 10KB, 100KB, 1MB

        for size in test_sizes:
            info_print(f"Testing {size} byte data transfer")

            # Construct HTTP GET request with size parameter
            http_request = (
                f'GET /?size={size} HTTP/1.1\r\n'
                f'Host: {server_address[0]}:{server_address[1]}\r\n'
                f'User-Agent: Shadowsocks-Test-Client/1.0\r\n'
                f'Connection: keep-alive\r\n'
                f'\r\n'
            ).encode()

            # Test encrypted sending
            start_time = time.time()
            assert client.send_encrypted_data(http_request), f"{size} byte data sending failed"

            # Use standard HTTP client to receive and parse response
            # First receive enough data to parse HTTP response headers
            start_receive_time = time.time()
            
            header_data = b''
            header_end_marker = b'\r\n\r\n'
            max_header_time = 5.0
            start_receive_time = time.time()
            
            while header_end_marker not in header_data:
                chunk = client.receive_encrypted_data(8192)
                if not chunk:
                    # If connection is closed or timeout, fail
                    if time.time() - start_receive_time > max_header_time:
                        raise TimeoutError("Timeout receiving HTTP response headers")
                    time.sleep(0.01) # Brief wait
                    continue
                header_data += chunk

            assert header_end_marker in header_data, "Failed to receive complete HTTP response headers"
            
            # 2. Parse response headers, get Content-Length
            header_end_pos = header_data.find(header_end_marker)
            header_text = header_data[:header_end_pos].decode('utf-8')

            content_length = -1
            for line in header_text.split('\r\n'):
                if line.lower().startswith('content-length:'):
                    content_length = int(line.split(':', 1)[1].strip())
                    break
            
            assert content_length != -1, "Content-Length not found in response headers"

            # 3. Receive response body
            # The part after response headers is the start of response body
            body_so_far = header_data[header_end_pos + len(header_end_marker):]

            # Use a list to collect data chunks, more efficient than repeatedly concatenating byte strings
            body_chunks = [body_so_far]
            bytes_received = len(body_so_far)

            while bytes_received < content_length:
                chunk = client.receive_encrypted_data(1024)
                if not chunk:
                    continue
                body_chunks.append(chunk)
                bytes_received += len(chunk)

            # The entire response body has been received
            full_body = b''.join(body_chunks)
            
            # Verify that the received data length is correct
            assert len(full_body) == content_length, \
                f"Received data length ({len(full_body)}) does not match Content-Length ({content_length})"
            
            end_time = time.time()

            duration = end_time - start_time
            throughput = (size + content_length) / duration / 1024  # KB/s
            success_print(f"{size} byte data transfer successful")
            info_print(f"Duration: {duration:.3f} seconds")
            info_print(f"Throughput: {throughput:.2f} KB/s")
        
        client.close()
        success_print("Performance test completed")
        
    finally:
        info_print("Starting to stop HTTP server")
        httpd.server_close()
        info_print("HTTP server stopped successfully")

def test_real_website_request():
    """Test sending requests to real websites through Shadowsocks"""
    info_print("Testing access to real websites through Shadowsocks proxy")
    
    client = ShadowsocksClient(
        host='127.0.0.1',
        port=server_port,
        encryption_method='aes-256-gcm',
        encryption_password=test_password
    )
    
    assert client.connect(), "Real website test client connection failed. Need to start server: socks_server --port server_port --encryption_method aes-256-gcm --password test123"
    
    # Test accessing IP query service
    info_print("Testing access to IP query service (httpbin.org/ip)")
    
    # Connect to target server
    assert client.connect_to_target('httpbin.org', 80), "Failed to connect to httpbin.org through proxy"
    
    # Send HTTP request
    http_request = (
        b'GET /ip HTTP/1.1\r\n'
        b'Host: httpbin.org\r\n'
        b'User-Agent: Shadowsocks-Test-Client/1.0\r\n'
        b'Connection: close\r\n'
        b'\r\n'
    )
    
    assert client.send_encrypted_data(http_request), "Failed to send HTTP request"
    success_print("HTTP request sent successfully")
    
    # Receive response - improved version
    response_data = b''
    total_received = 0
    max_attempts = 10  # Maximum number of attempts
    attempt = 0
    
    info_print("Starting to receive response data...")
    
    while attempt < max_attempts:
        try:
            # Set shorter timeout to avoid infinite waiting
            client.socket.settimeout(5.0)
            chunk = client.receive_encrypted_data(4096)
            
            if chunk:
                response_data += chunk
                total_received += len(chunk)
                info_print(f"Received {len(chunk)} bytes of data, total {total_received} bytes")
                attempt = 0  # Reset attempt count
            else:
                attempt += 1
                info_print(f"No data received, attempt {attempt}/{max_attempts}")
                if attempt >= 3:  # Exit after 3 consecutive attempts without receiving data
                    break
                time.sleep(0.1)  # Brief wait
                
        except socket.timeout:
            attempt += 1
            info_print(f"Receive timeout, attempt {attempt}/{max_attempts}")
            if attempt >= 3:
                break
        except Exception as e:
            error_print(f"Error receiving data: {e}")
            break
    
    # Restore default timeout
    client.socket.settimeout(10)
    
    assert response_data, "No response data received"
    success_print(f"Successfully received response ({len(response_data)} bytes)")
    
    # Display raw hexadecimal data (for debugging)
    info_print("Raw response data (hexadecimal):")
    print("-" * 60)
    print(response_data[:200].hex())
    if len(response_data) > 200:
        print("...")
    print("-" * 60)
    
    # Parse response
    try:
        response_text = response_data.decode('utf-8', errors='ignore')
        info_print("HTTP response content:")
        print("-" * 60)
        print(response_text)
        print("-" * 60)
        
        # Analyze response structure
        if '\r\n\r\n' in response_text:
            header_end = response_text.find('\r\n\r\n')
            headers = response_text[:header_end]
            body = response_text[header_end + 4:]
            
            info_print("HTTP response headers:")
            print(headers)
            info_print(f"HTTP response body ({len(body)} bytes):")
            print(body)
            
            # Check if IP information is included
            assert '"origin"' in body, "IP address information not found in response body"
            # Extract IP address
            import re
            ip_match = re.search(r'"origin":\s*"([^"]+)"', body)
            assert ip_match, "IP address not found"
            ip_address = ip_match.group(1)
            info_print(f"Detected IP address: {ip_address}")
        else:
            warning_print("Response format incorrect, HTTP header separator not found")
            info_print(f"Complete response: {repr(response_text)}")
            
    except Exception as e:
        error_print(f"Failed to parse response: {e}")
        info_print("Raw response data:")
        print(response_data[:500].decode('utf-8', errors='ignore'))
    
    client.close()
    success_print("Real website access test completed")

def test_multiple_website_requests():
    """Test accessing multiple different websites"""
    info_print("Testing access to multiple different websites")

    # Test website list
    test_sites = [
        ('baidu.com', 80, '/', 'Baidu homepage'),
        ('taobao.com', 80, '/', 'Taobao homepage'),
        ('qq.com', 80, '/', 'QQ homepage')
    ]
    
    for host, port, path, description in test_sites:
        info_print(f"Testing access: {description} ({host}{path})")
        
        # Create independent client connection for each website
        client = ShadowsocksClient(
            host='127.0.0.1',
            port=server_port,
            encryption_method='aes-256-gcm',
            encryption_password=test_password
        )
        
        try:
            # Connect to Shadowsocks server
            assert client.connect(), f"Client connection failed: {description}. Need to start server: socks_server --port server_port --encryption_method aes-256-gcm --password test123"
            
            # Connect to target server
            assert client.connect_to_target(host, port), f"Failed to connect to {host}:{port}"
            
            # Send HTTP request
            http_request = (
                f'GET {path} HTTP/1.1\r\n'
                f'Host: {host}\r\n'
                f'User-Agent: Shadowsocks-Test-Client/1.0\r\n'
                f'Connection: close\r\n'
                f'\r\n'
            ).encode()
            
            assert client.send_encrypted_data(http_request), f"Failed to send request to {host}{path}"
            
            # Receive response
            response_data = b''
            while True:
                chunk = client.receive_encrypted_data(4096)
                if not chunk:
                    break
                response_data += chunk
            
            assert response_data, f"No response received from {host}{path}"
            success_print(f"Successfully accessed {description}")
            
            # Display response summary
            try:
                response_text = response_data.decode('utf-8')
                # Only show first few lines
                lines = response_text.split('\n')[:10]
                info_print(f"Response summary ({len(response_data)} bytes):")
                for line in lines:
                    if line.strip():
                        print(f"  {line}")
                if len(response_text.split('\n')) > 10:
                    print("  ...")
            except:
                info_print(f"Response data ({len(response_data)} bytes)")
            
            # Close current client connection
            client.close()
            
        except Exception as e:
            error_print(f"Error accessing {host}{path}: {e}")
            try:
                client.close()
            except:
                pass
            raise  # Re-raise exception to make test fail
        
    success_print("All website access tests passed")

def test_socks_udp_request():
    """Test sending UDP requests through SOCKS proxy"""
    # Check if port 1080 is occupied and if the occupier is socks service    
    info_print("Testing sending UDP requests through SOCKS proxy")
    
    # Start UDP echo server
    echo_server = UDPEchoServer()
    echo_server.start()
    echo_host, echo_port = echo_server.get_address()
    info_print(f"UDP echo server running on {echo_host}:{echo_port}")
    
    try:
        # Create UDP client with SOCKS proxy
        # Use socks library to create SOCKS5 proxy connection
        sock = socks.socksocket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.set_proxy(socks.SOCKS5, '127.0.0.1', 1080)  # SOCKS proxy address and port
        sock.settimeout(20)  # Set timeout

        # Send test data
        test_data = b"Hello, UDP echo server!"
        info_print(f"Sending {len(test_data)} bytes of data to {echo_host}:{echo_port} through SOCKS proxy")
        sock.sendto(test_data, (echo_host, echo_port))
        
        # Receive echo data
        info_print("Waiting to receive echo data...")
        response_data, response_addr = sock.recvfrom(1024)
        
        # Verify response
        assert response_data == test_data, f"Echo data mismatch: sent {test_data}, received {response_data}"
        success_print(f"Successfully received echo data ({len(response_data)} bytes)")
        info_print(f"Echo data: {response_data}")
        
        # Close socket
        sock.close()
        
    finally:
        # Stop UDP echo server
        echo_server.stop()
    
    success_print("SOCKS proxy UDP request test passed")

def test_download_image_via_socks():
    """Test downloading images from real network through SOCKS proxy"""
    info_print("Testing downloading real network images through SOCKS proxy")
    
    # Test image URL list - use some publicly accessible small images
    test_images = [
        {
            'url': 'https://httpbin.org/image/png',
            'filename': 'test_image.png',
            'expected_type': 'image/png',
            'description': 'PNG image'
        },
        {
            'url': 'https://httpbin.org/image/jpeg',
            'filename': 'test_image.jpg', 
            'expected_type': 'image/jpeg',
            'description': 'JPEG image'
        },
        {
            'url': 'https://www.baidu.com/img/PCtm_d9c8750bed0b3c7d089fa7d55720d6cf.png',
            'filename': 'baidu_logo.png',
            'expected_type': 'image/png',
            'description': 'Baidu Logo image'
        }
    ]
    
    import urllib.request
    import urllib.parse
    import os
    import tempfile
    
    # Create temporary directory to store downloaded images
    temp_dir = os.path.join(os.getcwd(), 'tmp')
    os.makedirs(temp_dir, exist_ok=True)
    info_print(f"Using temporary directory: {temp_dir}")
    
    try:
        for image_info in test_images:
            info_print(f"Testing download: {image_info['description']} ({image_info['url']})")
            
            # Set SOCKS proxy - use socks library
            import socks
            import socket
            
            # Create SOCKS socket
            socks.set_default_proxy(socks.SOCKS5, "127.0.0.1", 1080)
            socket.socket = socks.socksocket
            
            # Create custom opener for HTTPS
            import ssl
            import urllib.request
            
            # Create SSL context
            ssl_context = ssl.create_default_context()
            ssl_context.check_hostname = False
            ssl_context.verify_mode = ssl.CERT_NONE
            
            # Create HTTPS handler
            https_handler = urllib.request.HTTPSHandler(context=ssl_context)
            opener = urllib.request.build_opener(https_handler)
            urllib.request.install_opener(opener)
            
            # Download image
            try:
                info_print(f"Starting download {image_info['url']}...")
                response = urllib.request.urlopen(image_info['url'], timeout=30)
                
                # Check response status
                assert response.getcode() == 200, f"HTTP status code is not 200: {response.getcode()}"
                
                # Check Content-Type
                content_type = response.headers.get('Content-Type', '')
                info_print(f"Content-Type: {content_type}")
                
                # Read image data
                image_data = response.read()
                assert image_data, "Downloaded image data is empty"
                
                # Save to temporary file
                file_path = os.path.join(temp_dir, image_info['filename'])
                with open(file_path, 'wb') as f:
                    f.write(image_data)
                
                # Verify file
                file_size = os.path.getsize(file_path)
                assert file_size > 0, "Downloaded file size is 0"
                assert file_size == len(image_data), "File size does not match downloaded data length"
                
                success_print(f"Successfully downloaded {image_info['description']}")
                info_print(f"File size: {file_size} bytes")
                info_print(f"Save path: {file_path}")
                
                # Basic image format validation
                if image_data.startswith(b'\x89PNG'):
                    info_print("Detected PNG format")
                elif image_data.startswith(b'\xff\xd8\xff'):
                    info_print("Detected JPEG format")
                elif image_data.startswith(b'GIF'):
                    info_print("Detected GIF format")
                else:
                    info_print("Unknown image format")
                
                # Keep downloaded image files for debugging
                info_print(f"Image file saved: {file_path}")
                
            except urllib.error.URLError as e:
                # If network error, continue testing other images
                assert False, f"Download {image_info['url']} failed: {e}"
            except Exception as e:
                assert False, f"Error processing {image_info['url']}: {e}"
            finally:
                # Reset SOCKS proxy settings
                try:
                    # Restore original socket
                    import socket
                    socket.socket = socket._socketobject if hasattr(socket, '_socketobject') else socket.socket
                    # Reset urllib opener
                    urllib.request.install_opener(urllib.request.build_opener())
                except:
                    pass
        
        success_print("Image download test completed")
        
    finally:
        # Keep downloaded image files for debugging and verification
        info_print(f"All image files saved to: {temp_dir}")

if __name__ == "__main__":
    # Run pytest
    pytest.main([__file__, "-v"])

