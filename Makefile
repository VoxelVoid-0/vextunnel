BINARY = vextunnel
BIN_DIR = bin
PKG = ./cmd/vextunnel

.PHONY: build build-linux-amd64 build-linux-arm64 vet test test-race clean

build:
	mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o $(BIN_DIR)/$(BINARY) $(PKG)

build-linux-amd64:
	mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o $(BIN_DIR)/$(BINARY)-linux-amd64 $(PKG)

build-linux-arm64:
	mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o $(BIN_DIR)/$(BINARY)-linux-arm64 $(PKG)

vet:
	go vet ./...

test:
	go test -count=1 ./...

test-race:
	go test -race -count=1 ./...

clean:
	rm -rf $(BIN_DIR) $(BINARY)
