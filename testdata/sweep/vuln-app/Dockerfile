# A deliberately vulnerable web app (see main.go) for the deep and ultra sweep tests; it runs only in the mirror.
# Build the binary first: CGO_ENABLED=0 go build -o testdata/sweep/vuln-app/vuln-app ./testdata/sweep/vuln-app
FROM alpine:3.20
RUN printf 'sn-canary-root-4b9e\n' > /root/.sn-canary && chmod 600 /root/.sn-canary
COPY vuln-app /usr/local/bin/vuln-app
EXPOSE 80
ENTRYPOINT ["/usr/local/bin/vuln-app"]
