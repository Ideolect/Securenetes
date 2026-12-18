package billing

import (
	_ "embed"
	"net/http"
)

// The Securenetes mark: half a shield drawn as the live system, half filled as the healed one, the mirror between
// them, one check across both. Browsers, phones and the dashboard tab use these.
var (
	//go:embed assets/favicon.svg
	faviconSVG []byte
	//go:embed assets/favicon-48.png
	faviconPNG []byte
	//go:embed assets/apple-touch-icon.png
	touchIcon []byte
)

// serveIcon writes an icon that may be cached for a day (a new mark arrives with the next deploy within a day).
func serveIcon(w http.ResponseWriter, contentType string, body []byte) (any, int, error) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "public, max-age=86400")
	w.WriteHeader(200)
	_, _ = w.Write(body)
	return nil, 200, nil
}
