package billing

import (
	"bytes"
	_ "embed"
	"regexp"
)

// freePage is /pay while plans.OpenAccess makes everything free: get a key, use a key, or sign in with email.
//
//go:embed free.html
var freePage []byte

var (
	openOnly   = regexp.MustCompile(`(?s)<!--open-->.*?<!--/open-->`)
	closedOnly = regexp.MustCompile(`(?s)<!--closed-->.*?<!--/closed-->`)
)

// homeFor is the product page for this release. The page never shows a plan or a price in either release (those
// live only on /pay); the free release keeps its <!--open--> parts, a release that sells plans its <!--closed--> parts.
func homeFor(home []byte, open bool) []byte {
	drop, keep := closedOnly, "open"
	if !open {
		drop, keep = openOnly, "closed"
	}
	h := drop.ReplaceAll(home, nil)
	h = bytes.ReplaceAll(h, []byte("<!--"+keep+"-->"), nil)
	return bytes.ReplaceAll(h, []byte("<!--/"+keep+"-->"), nil)
}
