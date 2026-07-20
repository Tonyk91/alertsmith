# Build
FROM golang:1.24-alpine AS build
WORKDIR /src
COPY go.mod ./
RUN go mod download
COPY . .
# Static binary; no libc to keep current in the runtime image.
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/ingester ./cmd/ingester

# Run
#
# Distroless static: no shell, no package manager, nothing to pivot to. The
# ingester's entire job is parsing untrusted input, which makes it the service
# most worth giving nothing to work with.
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/ingester /ingester
USER nonroot:nonroot
EXPOSE 8080
ENTRYPOINT ["/ingester"]
