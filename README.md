A C++20 Modules and C++20 Coroutines based socks server for personal use.

# Dependencies and environemtns

- async_simple. The cmake script will try to download and build async_simple automatically.
- libsodium
- OpenSSL
- libstdc++. At least libstdc++12. Not tested with other versions.
- clang (>= 22). Not tested with otherversions.
- cmake. >= 3.28
- ninja. >= 1.11
- Linux 4.9.

# TODO

Due to environment limitation, the server uses epoll to mimic async IO. Try to use IOUring when we have newer kernel.

# Build

```
mkdir build
cd build
cmake -GNinja ..
ninja
```

# Test

We need client from shadowsocks to perform the test.

```
socks_server --port 8388 --encryption_method aes-256-gcm --password test123
shadowsocks/local.py -s 127.0.0.1  -p 8388 -m aes-256-gcm -b 127.0.0.1 -l 1080 -k test123
pytest test/socks_test.py
```

# Run

Run `socks_server --help` to see the arguments.

To run the server, edit `/etc/systemd/system/socks_server.service`:

```
# /etc/systemd/system/socks_server.service

[Unit]
Description=My Socks Server
After=network.target

[Service]
Type=simple

ExecStart=/root/socks_server --port=<port>  --password=<password>

[Install]
WantedBy=multi-user.target
```

then,

```
systemctl daemon-reload
systemctl start socks_server
```
