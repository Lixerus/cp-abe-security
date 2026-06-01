# Makefile for Zero-Trust CP-ABE Proxy for MinIO
# Top-level targets:
#   build      — compile all three binaries (aa, proxy, client) into bin/
#   test       — run all unit tests with coverage
#   run-minio  — start a local MinIO server for development
#   run-proxy  — build and start the proxy server
#   clean      — remove build artifacts and AA data

.PHONY: build test run-proxy run-minio clean

# Build all binaries: aa (Attribute Authority CLI), proxy (reverse proxy),
# and client (demo CLI tool).
build:
	mkdir -p bin
	go build -o bin/aa ./cmd/aa
	go build -o bin/proxy ./cmd/proxy
	go build -o bin/client ./cmd/client

# Run all unit tests with verbose output and coverage percentages.
test:
	go test -v -cover ./...

# Launch a MinIO server for manual testing. Creates ~/minio-data if needed.
run-minio:
	mkdir -p ~/minio-data
	MINIO_ROOT_USER=minioadmin MINIO_ROOT_PASSWORD=minioadmin minio server ~/minio-data

# Build and start the proxy server (requires running MinIO and aa-data/).
run-proxy: build
	./bin/proxy --config config.yaml

# Remove build output and generated data.
clean:
	rm -rf bin/ aa-data/ audit.log
