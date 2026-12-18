package billing

import _ "embed"

// installScript is /install.sh: it downloads this machine's release binary from GitHub, checks it against the
// release's SHA256SUMS and installs it (curl -fsSL https://securenetes.storive.in/install.sh | sh).
//
//go:embed install.sh
var installScript []byte
