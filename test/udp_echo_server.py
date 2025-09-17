#!/usr/bin/env python3
"""
UDP echo server for testing SOCKS proxy UDP functionality
"""

import socket
import threading
import logging
import time

# Configure logging
logging.basicConfig(level=logging.INFO, format='[%(asctime)s] [%(levelname)s] %(message)s')

class UDPEchoServer:
    def __init__(self, host='127.0.0.1', port=0):
        self.host = host
        self.port = port
        self.socket = None
        self.running = False
        self.thread = None
        
    def start(self):
        """Start UDP echo server"""
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.bind((self.host, self.port))
        
        # Get the actually assigned port
        _, self.port = self.socket.getsockname()
        logging.info(f"UDP echo server started on {self.host}:{self.port}")
        
        self.running = True
        self.thread = threading.Thread(target=self._run)
        self.thread.daemon = True
        self.thread.start()
        
    def _run(self):
        """Server main loop"""
        while self.running:
            try:
                data, addr = self.socket.recvfrom(65536)
                logging.info(f"Received {len(data)} bytes of data from {addr}")
                
                # Echo data
                self.socket.sendto(data, addr)
                logging.info(f"Sent {len(data)} bytes of data to {addr}")
            except socket.error as e:
                if self.running:
                    logging.error(f"Socket error: {e}")
                break
            except Exception as e:
                if self.running:
                    logging.error(f"Unknown error: {e}")
                break
                
    def stop(self):
        """Stop UDP echo server"""
        self.running = False
        if self.socket:
            self.socket.close()
        if self.thread:
            self.thread.join(timeout=2)
        logging.info("UDP echo server stopped")
        
    def get_address(self):
        """Get server address"""
        return (self.host, self.port)

if __name__ == "__main__":
    # Start server for testing
    server = UDPEchoServer()
    server.start()
    
    try:
        # Keep running for 30 seconds
        time.sleep(30)
    except KeyboardInterrupt:
        pass
    finally:
        server.stop()