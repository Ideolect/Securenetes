package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/mzpworkspace/securenetes/internal/host"
	"github.com/mzpworkspace/securenetes/internal/prove"
)

// proveNetwork mirrors the network the snapshots form together (when it has two or more segments), proves each
// host's network heal there, and writes the heal scripts into out/hosts (none when out is "").
func proveNetwork(m *prove.Mirror, files []string, out string) (proofs []*prove.Proof, diffs, scripts []string, err error) {
	var snaps []*host.Snapshot
	for _, f := range files {
		s, err := host.Load(f)
		if err != nil {
			return nil, nil, nil, err
		}
		snaps = append(snaps, s)
	}
	n := host.BuildNetwork(snaps, files)
	if len(n.Segments) < 2 {
		return nil, nil, nil, nil
	}
	proofs, nm, err := prove.ProveNetwork(m, n)
	if nm != nil {
		diffs = append(diffs, nm.Differences...)
		defer nm.Close(m)
	}
	if err != nil {
		return nil, diffs, nil, err
	}
	if out == "" {
		return proofs, diffs, nil, nil
	}
	for _, s := range n.Hosts {
		if len(n.FirewallPlan(s)) == 0 {
			continue
		}
		dest := filepath.Join(out, "hosts", fmt.Sprintf("heal-net-%s.sh", s.Hostname))
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			return proofs, diffs, scripts, err
		}
		if err := os.WriteFile(dest, []byte(host.FirewallScript(n, s)), 0o700); err != nil {
			return proofs, diffs, scripts, err
		}
		scripts = append(scripts, dest)
	}
	return proofs, diffs, scripts, nil
}
