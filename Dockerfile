# One static Go binary in a distroless image (no shell, no package manager, non-root).
# Used by the admission gate (deploy/admission-gate.yaml), the billing server and the API.
FROM golang:1.24.7-bookworm@sha256:b8bae5bd9ba9b1f89b635c91c24cc75cea335a16fb5076310f38566fc674b1ec AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /securenetes ./cmd/securenetes

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /securenetes /usr/local/bin/securenetes
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/securenetes"]
