# Native OpenTofu recovery supervisor

The Linux supervisor uses a dedicated systemd service. Keep the existing launcher under its unprivileged user. Configure its `STACKWEAVER_LINUX_RECOVERY_SOCKET` as `/run/stackweaver-recovery/supervisor.sock` and order it after `stackweaver-recovery-supervisor.service`.

Install the independently verified OpenTofu executable at `/usr/local/libexec/stackweaver-recovery/tofu`. Keep that file and its ancestors root-owned and writable only by root. Load the packaged AppArmor policy in enforcing mode. Use a dedicated LUKS2 filesystem at `/var/lib/stackweaver-recovery`, a root-owned traversal directory `work` with mode `0711`, and a root-owned records directory `vault` with mode `0700`. Reserve the engine UID and GID range exclusively for the supervisor. Each outstanding scope preallocates five 512 MiB regions, in addition to the job working space on the volume.

Under AppArmor the engine and its providers get a temporary folder of their own in the work root, because the policy refuses `/tmp`. Providers open Unix sockets there, and the kernel limits such a path to 107 bytes. Keep the path of a custom work root within 65 bytes. Under SELinux they use the `/tmp` of their container.

The root-owned configuration file and both signing seed files require mode `0600`. Store the supervisor and catalog Ed25519 seeds as separate 32-byte files. Keep the independent disposal private key outside this host. The disposal public key in the configuration is base64-encoded. The API trusts the supervisor public key for the exact organization, agent pool and driver through its runtime-authority configuration.

```json
{
  "socket_path": "/run/stackweaver-recovery/supervisor.sock",
  "launcher_uid": 1001,
  "launcher_gid": 1001,
  "server_url": "https://stackweaver.example.com",
  "work_root": "/var/lib/stackweaver-recovery/work",
  "retained_root": "/var/lib/stackweaver-recovery/vault",
  "delegated_cgroup": "/sys/fs/cgroup/system.slice/stackweaver-recovery-supervisor.service",
  "engine": "/usr/local/libexec/stackweaver-recovery/tofu",
  "engine_version": "<qualified version>",
  "engine_sha256": "<verified executable SHA-256>",
  "first_engine_uid": 51498,
  "first_engine_gid": 51498,
  "policy": {
    "supervisor": "stackweaver-recovery-supervisor",
    "supervisor_sha256": "<qualified kernel supervisor profile SHA-256>",
    "engine": "stackweaver-recovery-engine",
    "engine_sha256": "<qualified kernel engine profile SHA-256>",
    "descendant": "stackweaver-recovery-descendant",
    "descendant_sha256": "<qualified kernel descendant profile SHA-256>"
  },
  "authority_id": "<API supervisor authority ID>",
  "authority_seed_file": "/etc/stackweaver/recovery-supervisor.seed",
  "catalog_url": "https://recovery.example.com/reservations",
  "catalog_signer_id": "<catalog authority ID>",
  "catalog_seed_file": "/etc/stackweaver/recovery-catalog.seed",
  "disposal_public_key": "<base64 Ed25519 public key>",
  "luks_uuid": "<LUKS2 volume UUID>",
  "recovery_key_id": "<independent operator key reference>",
  "runbook_version": "<operator runbook revision>",
  "scopes": 1,
  "bytes": 2684354560,
  "stop_seconds": 30
}
```

Use the SHA-256 values exported by the kernel for the profiles that passed qualification on this host. These values are in `/sys/kernel/security/apparmor/policy/profiles/<profile>.<id>/sha256`. Changing the engine or work path requires the corresponding AppArmor rules and qualification on the actual installation. Capture readiness requires access to the external recovery catalog over verified HTTPS. The launcher socket authenticates the configured launcher UID, and the launcher verifies the supervisor's root peer identity. A signed independent disposition and verification of the original empty cgroup are required before the supervisor disposes of a retained scope.

## Container recovery controller

Install `stackweaver-recovery-container-controller.service` on the engine host. Set the launcher's `RUNNER_CONTAINER_RECOVERY_SOCKET` to the controller's Unix socket and `RUNNER_CONTAINER_RECOVERY_UID` to the service UID. The service uses its root-owned JSON configuration and authenticates the launcher's configured UID on each connection. Place its allocation records on the encrypted backing mount in a private directory outside the worker's writable work and vault paths.

The host configuration identifies the pinned job image, the engine socket, the dedicated cgroup parent, the control directory, and the LUKS2 backing mount. The placement template uses the engine and launcher executable paths and SHA-256 values from the same image. Stock image paths are `/usr/local/libexec/stackweaver-recovery/tofu` and `/usr/local/bin/stackweaver-launcher`. The control directory holds the placement file and the two independent signing seeds. Workers mount it read-only. Point the worker's `STACKWEAVER_OCI_RECOVERY_FILE` at `/run/stackweaver-recovery/control/placement.json`. The worker mounts its exclusive LUKS2 work and vault under `/var/lib/stackweaver-recovery`.

Load `stackweaver-recovery-oci` for Docker with AppArmor. For rootless Podman use `stackweaver-recovery-oci.cil` with enforcing SELinux, one reserved category pair per slot, and the work, vault, and control types from the packaged module. Bind the pinned OpenTofu executable with type `stackweaver_recovery_engine_exec_t`. An in-process slot also pins `/usr/local/libexec/stackweaver-recovery/aux` and uses `stackweaver_recovery_auxiliary_exec_t` for that executable on SELinux. Configure the controller with the host's mapped executor UID and GID and the host UID of namespace root. The read-only bind of `/sys/fs/selinux/enforce` lets the worker confirm the live mode before opening a scope.

Set `slot.driver` to `inprocess` for a dedicated container running the in-process launcher. Reserve its slot before creating the container and give it the returned `sh.stackweaver.recovery-placement` label. Attach the controller to the full ID after the container starts. The launcher waits for the sealed placement before claiming work. A slot stays allocated through worker removal. Drain the launcher and verify the original stopped placement before disposal or replacement.

## Independent recovery catalog

Install `stackweaver-recovery-catalog.service` on the catalog host. Set `STACKWEAVER_RECOVERY_CATALOG_FILE` to a root-owned JSON file with mode `0600`. The service reads `listen`, `tls_cert`, `tls_key`, `catalogue` and `authorities`. The catalog storage entry records `path`, `luks_uuid` and `key_id`. Give this volume and the worker vault independent decryption keys. The `authorities` map pairs signing authority IDs with their base64-encoded Ed25519 public keys. Keep the corresponding signing seeds in the installed supervisor's protected control files.

Point the supervisor to the catalog's HTTPS `/reservations` endpoint. The original signed reservation and the signed SHA-256 metadata of completed snapshots are stored separately. An interrupted acknowledgment can be retried with the same record. Keep the catalog locator, key references and original reservation IDs with the operator's recovery material.

To restore during a management outage, mount the independently encrypted catalog and the exact retained backing read-only on the recovery workstation. Supply both in the root-owned recovery configuration. Use `vault.path`, `vault.luks_uuid` and `vault.key_id` for a LUKS2 vault. For a qualified CSI vault supply its physical identity and the storage authority's signed evidence in `vault.csi_volume` and `vault.csi_trust`. Use the same `authorities` map that verified the original reservation.

Run `stackweaver-launcher recovery-copy RESERVATION_ID normal /secure/restore.tfstate` with the recovery configuration. The command accepts `backup` or `emergency-file` when those copies exist. It verifies the original backing identity and the recorded SHA-256 before creating the owner-only file, and it refuses to replace an existing output. Keep the retained copy until an authorized recovery has settled the hold and the storage operator verifies disposal of the exact allocation.

## Qualified OpenTofu emergency renderer

Guarded apply and destroy use OpenTofu's structured `apply -json` output. The supervisor stores the complete emergency event and verifies the exact byte range of its state value. Use `recovery-copy RESERVATION_ID emergency-state /secure/restore.tfstate` for the state value, or `emergency-output` for the original event. The catalog binds the SHA-256 of both the original event and the embedded state.

The bundled Linux amd64 and arm64 OpenTofu 1.13.1 binaries and the installed Linux amd64 OpenTofu 1.13.9 binary were tested at the 512 MiB decoded limit. Each test filled the diagnostic stream before the emergency event. The restricted tests ran in a 6 GiB container memory limit with swap disabled. Peak recorded cgroup memory was about 3.18 GiB for bundled amd64, 3.61 GiB for bundled arm64 under emulation and 3.33 GiB for installed amd64. The captured files were restored offline and read by stock OpenTofu.

A cached or mirrored engine must match a qualified binary digest for its declared release and architecture. Repeat the boundary proof and update the qualification inventory when releasing a different binary or renderer. Qualify the installed memory, disk and timeout settings independently for the execution and publication profiles in use.

Guarded runs retain up to 2 MiB of standard output and 2 MiB of standard error separately. Use the `diagnostic-stdout` and `diagnostic-stderr` selectors with `recovery-copy` to retrieve those signed snapshots offline. The native run diagnostics endpoint allows a bounded excerpt for callers with current full-state read access.

## Authorize and settle a restored state

On the recovery workstation, run `stackweaver-launcher recovery-fingerprint /secure/restore.tfstate`. For a workspace with no admitted state version, use `recovery-fingerprint --first-state /secure/restore.tfstate`. Compare `retained_sha256` with the signed catalog receipt for that snapshot. The command keeps state values in the local file and prints the two digests and the serial.

As a workspace operator with lock and full-state write access, submit the independent placement proof to `POST /api/v2/workspaces/WORKSPACE_ID/actions/verify-runner-isolation`. Use the returned `hold_id` and `state_generation` to authorize recovery for the same workspace at `POST /api/v2/workspaces/WORKSPACE_ID/actions/authorize-state-recovery`. Supply `candidate_sha256`, `candidate_serial`, `hold_id`, `generation`, and `first_state` in the attributes of a `state-recovery-authorizations` JSON:API document. When a qualified large-profile switch is needed, request the `large` profile on the same recovery operation.

Keep the returned `recovery_id` with the recovery record. If the credential expires while the hold is active, authorize the same operation with that ID, the current held generation and the original candidate fingerprint. Use the replacement bearer to resume the operation.

Use the scoped token as the remote backend credential in a private CLI config file. In a fresh remote backend directory for the exact workspace, call `POST /api/v2/workspaces/WORKSPACE_ID/actions/lock` with that bearer and an empty JSON object before running `tofu init -input=false`. OpenTofu refreshes state during initialization, so the scoped operation must hold its verified recovery lock by then. Run stock `tofu state push /secure/restore.tfstate` with locking enabled. Its lock request reuses the same recovery lock, and its unlock leaves the workspace held pending settlement.

Call `POST /api/v2/workspaces/WORKSPACE_ID/actions/settle-state-recovery` with the scoped bearer. Its receipt records the finalized remote state version, digest and byte size. If that reply is lost, retry settlement with the same valid bearer to retrieve the same receipt. Remove the local scoped credential after settling. Check that the normal workspace download returns the receipt's SHA-256 before proceeding with the retained allocation's verified disposal.
