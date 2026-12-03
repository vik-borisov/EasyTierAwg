# HTTPS reverse proxy for the DPI-1 lab

The edge uses the Go standard library. Run the tests on loopback and build the
Linux ARM64 executable from this directory.

```sh
GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local go test ./...
GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=linux GOARCH=arm64 \
  go build -trimpath -buildvcs=false -o /tmp/https-edge .
```

```sh
/tmp/https-edge --listen 192.0.2.2:4433 --cert lab-cert.pem --key lab-key.pem \
  --backend http://127.0.0.1:18080 --tunnel-path /peer
```

HTTPS GET `/` returns 262144 bytes. The body concatenates SHA-256 digests of
integers 0 through 8191, each encoded as an unsigned 32-bit big-endian value.
Its SHA-256 is `5c34f691e37751b6f44d1c66b20fe7e3dc65f70530d6c58535aa58a5e7b1613c`.

A valid WebSocket Upgrade on exactly `/peer` is forwarded to the local
EasyTier WebSocket listener. A plain GET on that path, an Upgrade on an
unknown path, and a tunnel request containing a query return the ordinary 404
response. EasyTier authenticates the overlay connection. Both endpoints take
literal lab IPs and the proxy connects directly to the configured backend.
