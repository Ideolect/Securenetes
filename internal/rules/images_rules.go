package rules

// SN019 (image CVEs) and SN037 (credential baked into an image layer): need an image scanner (`--cve`).

import (
	"fmt"

	"github.com/mzpworkspace/securenetes/internal/images"
	"github.com/mzpworkspace/securenetes/internal/k8s"
)

func cveCheck(d k8s.Doc, _ []k8s.Doc) []string {
	spec := d.PodSpec()
	if spec == nil || !images.On() {
		return nil
	}
	var hits []string
	for _, c := range k8s.Containers(spec) {
		if !k8s.Truthy(c["image"]) {
			continue
		}
		img := k8s.PyStr(c["image"])
		var bad []images.Vuln
		for _, v := range images.Scan(img) {
			if (v.Type == "" || v.Type == "vuln") && (v.Severity == "CRITICAL" || v.Severity == "HIGH") {
				bad = append(bad, v)
			}
		}
		if len(bad) > 0 {
			fixed := ""
			if bad[0].Fixed != "" {
				fixed = ", fixed in " + bad[0].Fixed
			}
			hits = append(hits, fmt.Sprintf("image '%s' has %d critical/high CVEs (e.g. %s in %s%s)", img, len(bad),
				bad[0].ID, bad[0].Pkg, fixed))
		}
	}
	return hits
}

func layerCheck(d k8s.Doc, _ []k8s.Doc) []string {
	spec := d.PodSpec()
	if spec == nil || !images.On() {
		return nil
	}
	var hits []string
	for _, c := range k8s.Containers(spec) {
		img := ""
		if v, ok := c["image"]; ok {
			img = k8s.PyStr(v)
		}
		var found []images.Vuln
		for _, v := range images.Scan(img) {
			if v.Type == "secret" {
				found = append(found, v)
			}
		}
		if len(found) > 0 {
			hits = append(hits, fmt.Sprintf("image '%s' has %d secret(s) baked into its layers (e.g. %s in %s)",
				k8s.PyStr(c["image"]), len(found), found[0].ID, found[0].Pkg))
		}
	}
	return hits
}
