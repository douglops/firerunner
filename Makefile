BIN := bin/firerunner

.PHONY: all build test vet lint schema clean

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

clean:
	rm -rf bin
