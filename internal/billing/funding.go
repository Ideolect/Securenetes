package billing

import (
	_ "embed"
	"net/http"
)

// fundingManifest is the project's funding.json (https://fundingjson.org), a copy of the repository root file;
// TestFundingManifestMatchesRoot keeps the two equal.
//
//go:embed funding.json
var fundingManifest []byte

// fundingURLs is /.well-known/funding-manifest-urls: the manifest URLs this host allows to ask for funding for it.
const fundingURLs = "https://securenetes.storive.in/funding.json\n"

// servePlain writes a static public body with the security headers.
func servePlain(w http.ResponseWriter, contentType string, body []byte) (any, int, error) {
	for k, v := range securityHeaders {
		w.Header().Set(k, v)
	}
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(200)
	_, _ = w.Write(body)
	return nil, 200, nil
}
