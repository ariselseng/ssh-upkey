GO ?= go
CONTAINER_ENGINE ?= docker

.PHONY: build test race vet lint vuln check fuzz cross e2e clean

build:
	CGO_ENABLED=0 $(GO) build -trimpath -o ssh-upkey .

test:
	$(GO) test ./...

race:
	$(GO) test -race ./...

vet:
	$(GO) vet ./...

lint:
	staticcheck ./...

vuln:
	govulncheck ./...

check:
	$(GO) vet ./...
	staticcheck ./...
	govulncheck ./...
	$(GO) test -race ./...

fuzz:
	$(GO) test ./internal/authkeys -run '^$$' -fuzz '^FuzzParse$$' -fuzztime=10s
	$(GO) test ./internal/sshconfig -run '^$$' -fuzz '^FuzzConfigLine$$' -fuzztime=10s
	$(GO) test ./internal/sshconfig -run '^$$' -fuzz '^FuzzUpkeyBlocks$$' -fuzztime=10s
	$(GO) test ./internal/sshutil -run '^$$' -fuzz '^FuzzParseDebugLog$$' -fuzztime=10s

cross:
	mkdir -p dist
	@for os in linux darwin; do \
	  for arch in amd64 arm64; do \
	    out="dist/ssh-upkey_$${os}_$${arch}"; \
	    echo "building $$out"; \
	    CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch $(GO) build -trimpath -ldflags '-s -w' -o "$$out" . || exit 1; \
	  done; \
	done

e2e:
	CONTAINER_ENGINE=$(CONTAINER_ENGINE) ./test/run-docker.sh

clean:
	rm -rf ssh-upkey dist
