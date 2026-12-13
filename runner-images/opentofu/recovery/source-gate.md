# Recover one workspace on the source installation

Pause ordinary source mutations and runner dispatch before opening the recovery endpoint. Close every public, direct and internal listener path to the source API. Keep the unchanged source available only through the private gate and its pinned upstream address. Confirm that the original worker has stopped before issuing a scoped recovery credential. A missing original snapshot requires reconciling actual infrastructure before cutover proceeds.

Use a short-lived source user token with lock and full-state write access to the named workspace. Store the token in a private OpenTofu CLI configuration. The gate configuration carries the SHA-256 of that bearer so the source can still apply its own authorization and lock. Bind the TLS listener to the private route selected by the operator. Supply a protected trust anchor when the source uses private TLS.

```json
{
  "listen": "<private-address>:8443",
  "tls_cert": "/etc/stackweaver/source-gate/tls.crt",
  "tls_key": "/etc/stackweaver/source-gate/tls.key",
  "upstream_ca": "/etc/stackweaver/source-gate/upstream-ca.pem",
  "scope": {
    "upstream": "https://source-api.example.com",
    "public_origin": "https://private-recovery.example.com:8443",
    "organization": "example",
    "workspace": "affected-workspace",
    "workspace_id": "ws-aaaaaaaaaaaaaaaa",
    "bearer_sha256": "<lowercase-sha256-of-scoped-bearer>",
    "expires_at": "<UTC RFC3339 timestamp before the cutover>"
  }
}
```

Run `stackweaver-launcher recovery-source-gate /etc/stackweaver/source-gate/config.json` with the protected files. Initialize a fresh stock OpenTofu client with the gate's exact HTTPS hostname and port, the verified organization and the affected workspace. Pull the source state, push the operator-approved recovery file under the normal source lock, then pull the finalized state. Verify the raw state SHA-256 and serial against the acknowledged source version. The gate verifies that each state URL belongs to the selected workspace before allowing a read or a supported reserved upload.

Stop the gate and revoke the scoped token after verification. Confirm that the gate is closed and the source has drained every previously admitted request before taking the matching backup. Keep the source write routes closed through replacement and any backup-based rollback.
