BINARY := gostunnel
GO ?= go
VERSION ?= dev
COMMIT ?= $(shell git rev-parse --short=8 HEAD 2>/dev/null)
LDFLAGS := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT)

LINUX_ARCHES := amd64 arm64 loong64 riscv64 ppc64le s390x

.PHONY: build test vet run linux $(LINUX_ARCHES) clean

build:
	$(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(BINARY) .

test:
	$(GO) vet ./...
	$(GO) test ./... -count=1 -v

vet:
	$(GO) vet ./...

run: build
	./$(BINARY) --config config.json

linux: $(LINUX_ARCHES)

$(LINUX_ARCHES):
	GOOS=linux GOARCH=$@ CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o $(BINARY)-$@ .

clean:
	rm -f $(BINARY) $(addprefix $(BINARY)-,$(LINUX_ARCHES))