FROM golang:1.22.12 AS build

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd cmd
COPY internal internal
COPY schema schema
RUN CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o /out/firerunner ./cmd/firerunner

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/firerunner /firerunner
USER nonroot:nonroot
ENTRYPOINT ["/firerunner"]
