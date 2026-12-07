"""Public keys that may sign Securenetes licences: key id -> base64 raw Ed25519 key.

Fill this in once, from `securenetes-billing keygen`. Only the PUBLIC key goes
here; the private key stays on the billing server (env SN_SIGNING_KEY).
To rotate: add the new key id, switch the server to it, and remove the old
id once every issued licence signed by it has expired.

Deliberately not read from an environment variable: anyone could point it at
their own key and sign themselves an Infra licence.
"""
PUBLIC_KEYS: dict[str, str] = {
    # "sn-2026-12": "PASTE_PUBLIC_KEY_FROM_KEYGEN",
}
