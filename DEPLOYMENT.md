# GameKey deployment

This branch is intentionally not deployed automatically. Existing tracked `private.key` and `keys.db` were present in a public repository. Treat signing material and license keys as exposed. Do not use them for new deployments. Remove them from repository history with the repository owner's approval, rotate signing material, and update the authorized client to trust the new public key before rollout. Reissue affected keys.

Configure on the server (not in Git):
- GK_SIGNING_SEED: a fresh Ed25519 32-byte seed encoded as unpadded URL-safe base64.
- GK_ADMIN_PASSWORD: a strong unique password of at least 16 characters.
- GK_SESSION_SECRET: a random secret of at least 32 characters.
- GK_DATA_DIR: path on persistent storage, writable by the service. The default .data uses the service filesystem and does not survive redeploys on ephemeral hosting.

No paid storage or database is provisioned by these changes. Choose persistent storage before issuing real licenses.

Routes: POST /activate (key, device), POST /validate (token, device), GET /health, GET /admin. Admin is unavailable until configured. Keys expire from creation; each key permits one device by default. The public app requires the correct HTTPS URL; the client must not use the internal port.

Test on a staging environment with fresh generated keys, including activation, validation, expiry, revocation, and restart persistence. The code rejects expired tokens; re-activation with a valid key is required after expiry.
