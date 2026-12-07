FROM golang:1.26.11 AS build

# VERSION is the same ldflag GoReleaser sets. The default leaves DisplayVersion
# to read the module version from the build info.
ARG VERSION=dev

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd cmd
COPY internal internal
COPY schema schema
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X github.com/douglops/firerunner/internal/cli.Version=${VERSION}" -o /out/firerunner ./cmd/firerunner

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/firerunner /firerunner
USER nonroot:nonroot
ENTRYPOINT ["/firerunner"]
