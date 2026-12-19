# Orchestration key rotation

The orchestration signing helpers load the current key from the path passed to `LoadOrCreateServerKey`.
Agent-enrolment tokens carry the SHA-256 fingerprint of that server public key.

The key, envelope, request-signing and rotation-announcement primitives are implemented in
`internal/orchestra`. Poll/heartbeat HTTP wiring and persistent agent-side key pinning are not present yet; those
belong to the API and agent integration tasks. The runbook below describes the required sequence, not a claim that
the end-to-end service rotation has been exercised.

## Rotate

1. Generate a next Ed25519 keypair in a `0600` key file and set `SN_ORCH_KEY_NEXT` to that file's path.
   The server loads it with `LoadNextServerKey`; an unset variable means rotation is not in progress.
2. Start the server with the current key and the next key. The server signs new envelopes with the
   current key and includes a signed `next_public_key` announcement in poll and heartbeat replies.
3. Agents verify the announcement with the key they already pinned. They pin the announced key only
   after signature verification.
4. Keep both public keys pinned and accept envelopes from both for at least one lease and approval
   timeout (`Lease + 60 s`, plus any in-flight HTTP retry).
5. Remove the old key only after every agent has completed or re-polled under the next key. Remove
   `SN_ORCH_KEY_NEXT`; promote it to the current key and enrolment requires no server restart dance.

Never put a private key into logs, audit details, HTTP bodies, or error strings. Key files must be
mode `0600`. If a key file is mode `0644`, Securenetes refuses to start.
