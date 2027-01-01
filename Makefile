GO ?= go
GOFMT ?= gofmt
TARGET ?= sockets-go

.PHONY: all build run fmt check test race clean

all: build

build:
	$(GO) build -trimpath -o $(TARGET) .

run:
	$(GO) run .

fmt:
	$(GOFMT) -w *.go

check:
	$(GO) vet ./...

test:
	$(GO) test -v ./...

race:
	$(GO) test -race ./...

clean:
	rm -f $(TARGET)
