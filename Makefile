BIN := bin/firerunner

.PHONY: all build test vet lint schema clean demos

all: build

build:
	go build -trimpath -o $(BIN) ./cmd/firerunner

test:
	go test ./...

vet:
	go vet ./...

lint:
	golangci-lint run

schema:
	go run ./cmd/gen-schema -o schema/firerunner-v1.schema.json

# Record docs/demo/*.gif from the tapes. Needs vhs, ttyd, ffmpeg, and gifsicle.
demos: build
	PATH="$(CURDIR)/bin:$$PATH" bash docs/demo/record.sh

clean:
	rm -rf bin docs/demo/.out
