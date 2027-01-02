# Host configuration: `logos-core-nim.app-config.v1`

The Host Embedding API (RUNTIME §13) takes one configuration at `logos_runtime_create`, in a format
the implementation names and documents (RUNTIME §13.3: "The implementation MUST document each
supported identifier and its configuration semantics"). logos-core-nim supports one format, chosen
in DECISIONS G76 for any embedding host:

| | |
|---|---|
| Identifier | `logos-core-nim.app-config.v1` (`LCN_RUNTIME_CONFIG_FORMAT_APP_V1` in `logos_runtime.h`) |
| Encoding | one Logos deterministic-CBOR value (INTERFACE §4.4), nothing after it |
| Schema | `lcn.app_config`, below (`src/logos_core/runtime/host_config.cddl`) |

```c
logos_runtime_config_t config = {
    .abi_version = LOGOS_RUNTIME_HOST_ABI_VERSION,
    .struct_size = sizeof config,
    .configuration_format = LCN_RUNTIME_CONFIG_FORMAT_APP_V1,
    .configuration = bytes,          /* the encoded lcn.app_config */
    .configuration_len = bytes_len,
};
logos_runtime_t* runtime;
logos_result_t r = logos_runtime_create(&config, &runtime);
```

Any other identifier, and any configuration this page does not allow, is rejected with
`LOGOS_ERR_INVALID_PARAMS` and a message. Only undecodable bytes carry a `logos.invalid_params_detail`
(`malformed-cbor` or `non-deterministic-cbor`). The configuration is borrowed for the call: the Runtime
keeps a copy. `create` opens no file, starts no thread and runs no module code.

The whole configuration is protected bootstrap and deployment input in the sense of RUNTIME §8
l.1313-1314: whoever can write it decides which code runs and under which authority policy. Supply it
from a source only the host's owner can change.

## Schema

```cddl
; logos-core-nim.app-config.v1: the Host Embedding API configuration (RUNTIME
; §13.3 configuration_format; decision G76). One Logos deterministic-CBOR
; lcn.app_config value. docs/HOST-CONFIG.md documents each field.
;
; An array that is present is non-empty, and the checks the schema cannot
; express (unique ids, ordering, the orchestration instance, the authority
; instance, the package manager instance, the artifact adoption list, the
; stop deadlines) are applied at logos_runtime_create (runtime/host_config.nim).
; lcn.authority_policy is the Capability Authority's policy input,
; authority/policy.cddl (docs/AUTHORITY-POLICY.md).

lcn.app_config = {
  runtime: lcn.app_runtime,
  policy: lcn.app_policy,
  orchestration: lcn.app_instance_id,
  modules: [* lcn.app_module],
  ? ordering: [* lcn.app_ordering],
  ? declarations: [* lcn.app_declaration],
  ? call_audit: lcn.app_call_audit,
  ? routing: [* lcn.app_routing_rule],
  ? transport: lcn.app_transport,
  ? remote: lcn.app_remote,
  ? permissions: lcn.app_permissions,
  ? state_transfers: [* lcn.app_state_transfer],
  ? protected_inputs: [* lcn.app_protected_input],
  ; [G490] The instance that holds the Package Manager responsibility (RUNTIME
  ; l.293): the hosted_dynamic logos_package_manager, the one hosted module
  ; whose reserved name the Module Host accepts.
  ? package_manager: lcn.app_instance_id,
  ; [G505] Instances whose retained record may take a new artifact hash at a
  ; start, all other facts equal: the host's assertion that the instance keeps
  ; its state, grants and settings across a new library. logosd lists its own
  ; composed instances (package_manager, lcn_call), never an operator's.
  ? artifact_adoption: [* lcn.app_instance_id],
  ; [G561] Stop deadlines per module or instance (RUNTIME l.3699): an
  ; instance's explicit and enforcement stops, and their route drains, take
  ; the entry naming the instance, else its module's entry, else
  ; runtime.stop_deadline_ms. A release inside a Runtime shutdown has none:
  ; shutdown_grace_ms alone bounds it (RUNTIME l.3700, l.3723).
  ? stop_deadlines: [* lcn.app_stop_deadline],
  ; [G954] true: this library registers the static binding lcn_orchestrator,
  ; its reference orchestration module, at start, and a host's registration of
  ; that binding is refused. It selects code only: the role is orchestration's,
  ; the grants the policy's. false is the same as absent.
  ? builtin_orchestrator: bool,
  ; [G1423] The version of logos-core-nim that this configuration's generated
  ; rules were made for, as lcn-app-config prints it. A library of another
  ; version refuses the configuration. Absent: nothing is compared.
  ? core_version: tstr .size (1..64),
  ; [G1121, G1122] The host program each module's (or instance's) Module Host
  ; runs: the entry naming the instance (with its module), else the module's
  ; entry, else runtime.module_host. Each module's entry once and each
  ; instance's entry once (a listed instance under its own module), each
  ; program one runtime.host_programs defines, never the Module Loader.
  ? host_program_assignments: [* lcn.app_host_program_assignment],
  ; [G1130, G1131] Protected named AF_UNIX SOCK_STREAM channels between two
  ; modules' running Module Hosts (POSIX only; refused elsewhere).
  ? host_channels: [* lcn.app_host_channel],
  ; [G1133; PM l.1181-1190] Protected read-only packaged resource folders for
  ; sandboxed modules (canonical absolute directories, no execute).
  ? resource_folders: [* lcn.app_resource_folder],
  ; [AMEND LOADER §6.1, RUNTIME §5.3; G1311-G1314] Protected host-group
  ; definitions: one Module Host in `process` placement shared by admitted
  ; members (POSIX and Windows; refused under `-d:lcnDirectStaticOnly`).
  ? host_groups: [* lcn.app_host_group],
}

lcn.app_host_group = {
  name: tstr .size (1..128),
  placement: "process",
  ? program: tstr .size (1..64),
  ? controls: [* lcn.app_permission_setting],
  members: [* lcn.app_host_group_member],
  ? allow_solo_fallback: bool,
}

; Exactly one of `signer` (package-backed modules: SLH-DSA-SHA2-192s 48-byte
; public key) and `bootstrap_digest` (configured non-package modules: 32-byte
; BLAKE3-256 artifact hash) MUST be present.
lcn.app_host_group_member = {
  module: tstr .size (1..64),
  ? signer: bstr .size 48,
  ? bootstrap_digest: bstr .size 32,
}

lcn.app_host_program_assignment = {
  module: tstr .size (1..64),
  ? instance: lcn.app_instance_id,
  program: tstr .size (1..64),
}

lcn.app_host_channel = {
  name: tstr .size (1..64),
  module: tstr .size (1..64),
  ? instance: lcn.app_instance_id,
  target_module: tstr .size (1..64),
  ? target_instance: lcn.app_instance_id,
  ? require_display: bool,
}

lcn.app_resource_folder = {
  module: tstr .size (1..64),
  ? instance: lcn.app_instance_id,
  path: lcn.app_path,
}

lcn.app_runtime = {
  work_dir: lcn.app_path,
  ? state_root: lcn.app_path,
  ? store_dir: lcn.app_path,
  ? runtime_instance_id: tstr .size (1..128),
  ? startup_deadline_ms: uint32,
  ? stop_deadline_ms: uint32,
  ? shutdown_grace_ms: uint32,
  ? cancelled_start_ms: uint32,
  ? apply_deadline_ms: uint32,
  ? max_payload_depth: uint16,
  ? endpoint_dir: lcn.app_path,
  ? module_host: lcn.app_path,
  ? module_host_env: [* lcn.app_env_name],
  ? remote_program: lcn.app_path,
  ? allow_core_dumps: bool,
  ? host_programs: [* lcn.app_host_program],
  ? require_host_assignment: true,
}

; [G1121, G1123] A host program a Module Host may run in place of
; module_host (docs/HOST-PROGRAM.md §7): names unique, the path checked as
; module_host is, env the names it gets in place of module_host_env (absent:
; module_host_env's). disclaim_responsibility (macOS only, refused elsewhere):
; the program is spawned responsible for itself, so the system asks for its
; privacy permissions in its own name.
lcn.app_host_program = {
  name: tstr .size (1..64),
  path: lcn.app_path,
  ? env: [* lcn.app_env_name],
  ? disclaim_responsibility: true,
}

; module_host: the logos-module-host program, an absolute path (Tier 4b step
; 4b-3); without it hosted_dynamic is refused. module_host_env: the names of
; the variables every Module Host gets from the daemon's environment.
; remote_program: the logos_remote program, an absolute path (Tier 5 step
; 5-7a-2; DECISIONS G411); without it no remote profile is enabled here, and
; enabling a remote listener is MODULE_ERROR (G412).
; allow_core_dumps: Module Hosts and remote processes may dump core (DECISIONS
; G795); absent or false: they turn it off.
; host_programs: the named host programs host_program_assignments choose from;
; they need module_host. require_host_assignment (G1127): a package-backed
; instance in the process placement needs an assignment, or the Runtime
; refuses its start before the Module Loader is called (classification
; other, the reason naming the module).
lcn.app_env_name = tstr .size (1..128)

lcn.app_path = tstr .size (1..4096)

; allow-all: every operation is allowed (RUNTIME l.1547).
; capability-authority: the named logos_capability_authority instance decides
; (RUNTIME §9; DECISIONS I85). evaluation_deadline_ms: 1..60000, default 5000;
; recovery: the derived rules also apply after a binding loss (RUN-0860).
lcn.app_policy =
  { kind: "allow-all" } /
  {
    kind: "capability-authority",
    authority: lcn.app_instance_id,
    policy: lcn.authority_policy,
    ? evaluation_deadline_ms: uint32,
    ? recovery: bool,
  }

; Call audit (CA §9, §9.1): call_records is the in-memory ring's capacity,
; 1..1000000, default 4096; admission_call_records that of the ring for Open
; Admission consumers, the same range, default 1024; evidence the call-evidence
; signing key.
lcn.app_call_audit = {
  ? call_records: uint32,
  ? admission_call_records: uint32,
  ? evidence: lcn.app_evidence_key,
}

; kid: the logos.capability_authority.evidence_key_id verifiers map to this
; Runtime; secret_key_file: a 96-byte SLH-DSA-SHA2-192s secret key, mode 0600.
lcn.app_evidence_key = {
  kid: bstr .size (1..128),
  secret_key_file: lcn.app_path,
}

; Routing selection (RUNTIME l.846-856; DECISIONS I90, G254): a route
; from a module named caller (absent: any) to the module named callee is
; direct or uses local transport. The rule naming the caller wins; with no
; rule a route is direct. No rule names logos_module_loader, no callee is
; logos_runtime_control, and local-transport is refused where the platform
; has no unix-stream profile (TRANSPORT §8.2.1).
lcn.app_routing_rule = {
  ? caller: tstr .size (1..64),
  callee: tstr .size (1..64),
  mode: "direct" / "local-transport",
}

; The transport I/O thread's limits (TRANSPORT §5.2, §8.6; DECISIONS I90);
; an absent field keeps its default. docs/HOST-CONFIG.md lists every limit.
; frame_limit is at least 16 MiB (TRANSPORT l.371).
lcn.app_transport = {
  ? frame_limit: uint32,
  ? hello_timeout_ms: uint32,
  ? write_stall_timeout_ms: uint32,
  ? max_pending_output_bytes: uint64,
  ? conn_output_bytes: uint32,
  ? caller_undelivered_bytes: uint32,
  ? max_inbound: uint16,
  ? max_outbound: uint16,
  ? max_calls: uint32,
  ? max_in_flight: uint32,
}

; Remote transport (RUNTIME §9.3.9; Tier 5 step 5-7a-2; DECISIONS G125 (b),
; G408, G412, G415; docs/REMOTE.md). Only the embedding host sets it (logosd's
; compose, or a mobile/direct-static app configuring in_process).
; Exactly one of snapshot and snapshot_file is required: one deterministic-CBOR
; lcn.rch_snapshot (remote/carrier.cddl); its Runtimes with an active record
; are the enrolled ones. snapshot_file names a regular non-symlink file owned
; by the current effective user with mode 0600.
; in_process configures the in-process logos.remote.tls-tcp realization inside
; liblogos_runtime (mutually exclusive with runtime.remote_program; requires
; lcnInProcessRemote, policy.kind == "capability-authority", runtime.store_dir,
; and an explicit canonical lowercase UUIDv4 runtime.runtime_instance_id).
; listeners and exports: the deployment's records (RUNTIME l.3319-3321), held
; as Runtime Control holds them (lcn.rc_x is logos.runtime_control.x and
; lcn.rt_x is logos.runtime.x, generated from the mirrored contract), each
; address at most once and each export naming a listener here, validated as
; Runtime Control validates them.
; The four timeouts (DECISIONS G1200, [IMPL]; an absent field keeps its
; default; docs/HOST-CONFIG.md): facade_refresh_timeout_ms caps each call of
; a facade's refresh (5 s; 500 to 600000; G797); handshake_timeout_ms is each
; remote handshake's deadline, a dial's connect, handshake and Hello reply
; being three, on both the dialing and the listening side (10 s; 1000 to
; 120000); open_timeout_ms bounds a target's open_rc or open_session, a dial
; included (15 s; 1000 to 600000); process_start_timeout_ms bounds a remote
; listener or target process's start (10 s; 1000 to 600000; no effect with
; in_process).
; How a peer that no longer answers is noticed on this end of an Open Admission
; connection (DECISIONS G1353, [IMPL]; docs/HOST-CONFIG.md): keep_alive_idle_ms
; of silence before the first TCP keep-alive probe (15 s), keep_alive_interval_ms
; between probes (5 s), keep_alive_probes without an answer (3; 1 to 20), and, on
; the Control connection, unacknowledged_ms for data sent (30 s). The times are
; 1000 to 600000 and count in whole seconds, rounded up.
; open_admission bounds what callers without an enrollment may use.
lcn.app_remote = {
  ? snapshot: bstr .size (1..16842752),
  ? snapshot_file: lcn.app_path,
  ? in_process: lcn.app_remote_in_process,
  ? listeners: [* lcn.rc_remote_listener_record],
  ? exports: [* lcn.rc_provider_export_record],
  ? facades: [* lcn.app_remote_facade],
  ? facade_freshness_ms: uint32,
  ? max_continuation_hops: uint8,
  ? facade_refresh_timeout_ms: uint32,
  ? handshake_timeout_ms: uint32,
  ? open_timeout_ms: uint32,
  ? process_start_timeout_ms: uint32,
  ? keep_alive_idle_ms: uint32,
  ? keep_alive_interval_ms: uint32,
  ? keep_alive_probes: uint32,
  ? unacknowledged_ms: uint32,
  ? open_admission: lcn.app_open_admission,
}

; [IMPL; DECISIONS G1355 to G1361, G1370] The limits of Open Admission: what consumers
; without an enrollment may use of this Runtime (RUNTIME §9.3.9.1, §9.3.9.2;
; TRANSPORT §8.6). An absent field keeps its default; the defaults, the ranges and what happens at
; each limit are in docs/HOST-CONFIG.md, "Open Admission limits".
lcn.app_open_admission = {
  ? max_evaluations: uint32,
  ? max_evaluations_per_listener: uint32,
  ? evaluations_per_second: uint32,
  ? evaluations_per_second_per_listener: uint32,
  ? max_associations: uint32,
  ? max_associations_per_listener: uint32,
  ? max_routes_per_admission: uint32,
  ? kept_per_admission: uint32,
  ? kept_total: uint32,
  ? ended_routes_kept: uint32,
  ? idle_ms: uint32,
  ? diagnostic_lines: uint32,
  ? diagnostic_interval_ms: uint32,
  ? diagnostics_kept: uint32,
  ? hint_interval_ms: uint32,
  ? pending_request_bytes: uint32,
  ? max_reevaluations: uint32,
  ? control_workers: uint32,
  ? evaluation_workers: uint32,
  ? max_outgoing_associations: uint32,
  ? max_outgoing_per_consumer: uint32,
}

; [G125 (b)] In-process remote transport, and this Runtime's own credential:
; key_file: PKCS#8 DER ML-DSA-65 private key (regular non-symlink, mode 0600,
; owned by current uid, SPKI matching certificate), with exactly one of
; certificate and certificate_file (DER X.509 certificate).
; [G1540] The key and the certificate come together or not at all. Without them
; this Runtime connects under Open Admission alone, where the connecting side
; shows no certificate (TRANSPORT §8.4.3): an enabled listener and a started
; facade are refused, and so is every connection under Mutual Runtime Enrollment.
; trust_reestablish_revision [G1002]: read only when
; <store_dir>/remote-trust-mark.cbor is missing from a store that is not new;
; it must equal the snapshot's revision, and the start then writes the mark
; from the snapshot. Remove it after that start.
lcn.app_remote_in_process = {
  ? key_file: lcn.app_path,
  ? certificate: bstr .size (1..16384),
  ? certificate_file: lcn.app_path,
  ? trust_reestablish_revision: uint64,
}

; [5-7b; RUN-0286, RUN-0529, RUN-0530, RUN-0603, RUN-0604, RUN-1175]
; One remote-module facade provider record, from protected configuration:
; routing state, never a local module instance, and carries no instance,
; implementation, artifact, state_assignment or configuration.
lcn.app_remote_facade = {
  provider: tstr .size (1..128),
  module: tstr .size (1..64),
  primary_contract: logos.schema_commitment,
  ? implements: [* logos.schema_commitment],
  ? extends: [* logos.schema_commitment],
  target: lcn.app_remote_facade_target,
  ? started: bool,
}

lcn.app_remote_facade_target = {
  runtime_instance_id: tstr .size 36,
  address: lcn.rt_remote_listener_address,
  ? provider: tstr .size (1..128),
  ? module: tstr .size (1..64),
}

; The permission profile (RUNTIME l.1511, l.2450-2532; DECISIONS G110, G279,
; I93; docs/PERMISSIONS.md). Absent: no profile is selected and permission
; settings have the constant form (G229). profile names a profile this library
; ships. initial is the protected provisioning of a new instance's settings
; (RUNTIME l.2470): the entry naming the instance, else its module's entry,
; else revision 1 with no permission (l.2468). It never names the Module
; Loader, whose settings are its construction's (G253). Each permissions array
; is ascending by permission name and names only defined permissions the
; Runtime enforces; it may be empty.
lcn.app_permissions = {
  profile: "logos-core-nim.permission-profile.v1" / "logos-core-nim.permission-profile.v2" / "logos-core-nim.permission-profile.v3",
  ? initial: [* lcn.app_initial_settings],
  ; [5-8] Protected fallback initial settings for package-backed instances that
  ; have no instance or module entry in `initial` (R l.2468-2470; Batch D4/D1).
  ? default_package_permissions: [* lcn.app_permission_setting],
}

lcn.app_initial_settings = {
  module: tstr .size (1..64),
  ? instance: lcn.app_instance_id,
  permissions: [* lcn.app_permission_setting],
}

; logos.runtime_control.permission_setting (RUNTIME l.2265-2268)
lcn.app_permission_setting = {
  permission: tstr .size (1..128),
  constraints: bstr .size (1..1048576),
}

; One state transfer (RUNTIME l.3411-3418; DECISIONS I96, G305-G307),
; applied once, when start bootstraps, before anything starts. to is a listed
; instance new to the Runtime with its own state_assignment; from is an
; instance the Runtime retains or retired, not listed in modules. from is
; stopped and retired in the same write that creates to, which then gets
; from's state: move renames from's state directory to to's; copy copies it
; (at most max_bytes, default 1 GiB) and leaves it as it was. The entry is the
; deployment's assertion that to can use that state: the Runtime infers none
; from names, versions or contracts (RUN-0999). docs/HOST-CONFIG.md, "State
; transfer".
lcn.app_state_transfer = {
  from: lcn.app_instance_id,
  to: lcn.app_instance_id,
  mode: "move" / "copy",
  ? max_bytes: uint64,
}

; logos.runtime.module_instance_id (RUNTIME §9.2)
lcn.app_instance_id = tstr .size (1..128)

lcn.app_module = {
  instance: lcn.app_instance_id,
  module: tstr .size (1..64),
  implementation: lcn.app_implementation,
  ? primary_contract: logos.schema_commitment,
  ? implements: [* logos.schema_commitment],
  ? extends: [* logos.schema_commitment],
  ? requires: [* lcn.app_requirement],
  ? requested_permissions: [* lcn.app_permission],
  ? state_assignment: tstr .size (1..128),
  ? configuration: lcn.app_configuration,
  ? provisioned_configuration: bstr .size (1..8388608),
}

; One deterministic-CBOR logos.module_configuration.configuration_declaration
; (CONFIG §2): the module's schema binding and its optional package default.
; provisioned_configuration is this instance's protected value (CONFIG l.142;
; decision G141), a complete value of the binding's root; it needs
; configuration. docs/HOST-CONFIG.md says when a changed value takes effect.
lcn.app_configuration = bstr .size (1..16777216)

; logos.module_loader.direct_static, direct_dynamic and hosted_dynamic with
; the process or sandbox placement (LOADER §3), or package-backed
; hosted_dynamic selection pinned to an exact installed package identity
; (RUNTIME l.3483, PM §12; 5-8).
lcn.app_implementation =
  { strategy: "direct_static", binding: tstr .size (1..128) } /
  { strategy: "direct_dynamic", artifact: lcn.app_artifact } /
  { strategy: "hosted_dynamic", placement: "process", artifact: lcn.app_artifact } /
  { strategy: "hosted_dynamic", placement: "sandbox", artifact: lcn.app_artifact } /
  { strategy: "package", placement: "process", package: lcn.app_package_pin } /
  { strategy: "package", placement: "sandbox", package: lcn.app_package_pin }

; Exact package pin (PM §5, §12): package name and exact SemVer 2.0.0 version.
lcn.app_package_pin = {
  package: tstr .size (1..128),
  version: tstr .size (1..128),
}

; logos.module_loader.artifact (LOADER §3)
lcn.app_artifact = {
  id: tstr .size (1..128),
  local_path: lcn.app_path,
  hash: bstr .size 32,
  hash_suite: "logos.hash-suite.blake3-256",
}

; logos.package_manifest.provider_requirement (PACKAGE MANAGER §4)
lcn.app_requirement = {
  contract: logos.schema_commitment,
  cardinality: "single" / "all-runtime-visible",
}

; logos.package_manifest.requested_permission (PACKAGE MANAGER §4)
lcn.app_permission = {
  permission: tstr .size (1..128),
  constraints: bstr .size (1..1048576),
  ? reason: tstr .size (1..512),
}

; one lifecycle-ordering constraint (RUNTIME §3.7)
lcn.app_ordering = {
  prerequisite: lcn.app_instance_id,
  dependent: lcn.app_instance_id,
}

; One stop deadline (decision G561): exactly one of module and instance, each
; module and instance at most once, an instance listed in modules, never the
; Module Loader; deadline_ms 1..3600000.
lcn.app_stop_deadline = {
  ? module: tstr .size (1..64),
  ? instance: lcn.app_instance_id,
  deadline_ms: uint32,
}

; One accepted declaration per module name, for create_module (decision G55;
; RUNTIME l.3481-3490): lcn.app_module without instance, state_assignment and
; provisioned_configuration (a provisioned value belongs to an instance, never
; to a module name: RUN-0923). With persistent_state, each created instance
; gets a fresh state assignment.
lcn.app_declaration = {
  module: tstr .size (1..64),
  implementation: lcn.app_implementation,
  ? primary_contract: logos.schema_commitment,
  ? implements: [* logos.schema_commitment],
  ? extends: [* logos.schema_commitment],
  ? requires: [* lcn.app_requirement],
  ? requested_permissions: [* lcn.app_permission],
  ? persistent_state: true,
  ? configuration: lcn.app_configuration,
}

; The protected realization input of one instance (decision G400): protected
; construction input (RUNTIME l.1600-1601) that only the embedding host sets.
; At each realization attempt the Module Loader writes `input` to
; `<state_dir>/.lcn-protected-input`, and removes it when initialization
; returns, at release and at retirement (docs/HOST-CONFIG.md). The instance is
; listed in `modules`, has a state_assignment, and has at most one entry. Not
; for secrets: the file passes through a directory that backups and state
; copies may read.
lcn.app_protected_input = {
  instance: lcn.app_instance_id,
  input: bstr .size (1..16777216),
}
```

Maps are closed: an unknown key anywhere is rejected. An array that is present must be non-empty
(RUNTIME §8 l.1357), even where the CDDL writes `[*`; the CDDL tooling has no `+` occurrence yet. The
one exception is the `permissions` array of a `permissions.initial` entry, which may be empty.

## Fields

### `runtime`

| Field | Meaning |
|---|---|
| `work_dir` | Absolute path of a directory the Runtime owns. `direct_dynamic` artifacts are copied into private subdirectories here, verified and mapped from the copy (LOADER §3; DECISIONS I74). Created with mode 0700 (Windows: a protected DACL for this user alone) at `logos_runtime_start` if missing; one that exists is taken as it is (DECISIONS G753). |
| `state_root` | Optional absolute path under which module state directories are assigned (G143). Created at `start` if missing, as `work_dir` is. |
| `store_dir` | Optional absolute path of the directory that holds the Runtime's persistent state (below, "Persistent Runtime state"). It must be apart from `work_dir` and `state_root`: neither inside the other nor equal. [IMPL] The comparison is by path text and case-sensitive, so on a case-insensitive filesystem (Windows, and macOS by default) paths that differ only in case are not detected. Without it nothing persists. |
| `runtime_instance_id` | Optional `runtime_instance_id` for the Runtime, 1 to 128 bytes of text; only with `store_dir`. Without it, the identity is generated when the store is created and kept with it. |
| `startup_deadline_ms` | How long one module realization may take from authorization to `ready`, including its `_MODULE_init` (RUNTIME §3.4; G61). Default 120000. A module that is stopped while it starts has less time (`cancelled_start_ms`). It does not bound the Module Loader's start, which has its own deadline (below, "The Module Loader"). |
| `stop_deadline_ms` | How long a stop may take. Past it the instance stays `stopping` and reports `cleanup-timeout` until its cleanup ends, which completes the stop (RUNTIME l.575-577; DECISIONS G180); a Module Host is ended then. Default 10000. An entry of `stop_deadlines` gives a module or an instance its own figure (below). |
| `shutdown_grace_ms` | How long shutdown waits for in-flight work before cleanup is left unresolved (RUNTIME §10.2). Default 10000. It alone bounds a shutdown's releases: no stop deadline applies inside a shutdown (`stop_deadlines`, below). Size it as in-flight work, plus the longest path through `ordering` weighted by the expected release times, plus a margin (DECISIONS G566). |
| `cancelled_start_ms` | How long the initialization of a hosted module may still run once the module is stopped, by `stop_module` or by a shutdown (RUNTIME §3.4: it shortens the startup deadline of that start; DECISIONS G1436). It begins with the order of the stop, the start of the host program included, is part of that stop's deadline, and is never longer than four fifths of it, so that the host can end within it. At a shutdown `shutdown_grace_ms` stands for that deadline. At a shutdown it is one time for all modules. When it is over, the module's Module Host is ended and the stop completes without a failure; the Runtime's diagnostics name the module. Without this setting it is 2000, and at most a fifth of the stop's deadline. A shared host is ended only when no other module is left in it. It does not apply to a `direct` module, which cannot be ended. |
| `apply_deadline_ms` | How long a live configuration application (`apply_configuration`) may take, from its acceptance to the module's answer (CONFIG §8; DECISIONS G61, I87). When it passes, the outcome is unknown and the instance enters `error` with `configuration-indeterminate` (one already `stopping` stays `stopping`, CONFIG l.328), so the default is long: 120000. |
| `max_payload_depth` | The Runtime's one payload depth limit (INTERFACE §4.5.1 l.3104; DECISIONS G241, I88): how many arrays and maps may nest on any path of a payload, counted from the payload's own root (the root map is depth 1; byte-string contents are not traversed). It applies to every payload the Runtime decodes or validates: route call requests and responses, asynchronous calls, events, Runtime Control requests and responses, and configuration values (defaults, provisioned and updated). A payload one level deeper is refused before it is dispatched, accepted or delivered, with `LOGOS_ERR_INVALID_PARAMS` and no detail for a request (a provider's too-deep response or event is a `LOGOS_ERR_MODULE` failure or a dropped publication). 128 to 1024; default 1024. A transported route (Tier 4b) gives its frame decoder this limit plus the envelope's own levels. Modules built with lcn-gen's kit check their own inputs at 1024. |
| `endpoint_dir` | Absolute path of the directory under which the Runtime creates the endpoints of transported routes (TRANSPORT §8.2; DECISIONS G58, I90): one fresh `<8 hex>` directory of mode 0700 per served provider, holding the socket `logos_<module>.sock`. Default `<work_dir>/endpoints`. Used only when a `routing` rule selects `local-transport`: then it is created with mode 0700 at `start` if missing, and it must be a real directory of the Runtime's user that no one else can write to, or a root-owned sticky directory such as `/tmp`. Keep it short: the socket's name is shortened when the path would not fit the platform's `sun_path` (104 bytes on macOS, 108 on Linux, its NUL included), down to `logos_.sock` (DECISIONS G58, amended 2026-11-21); a directory that leaves no room for `<endpoint_dir>/<8 hex>/logos_.sock` cannot hold an endpoint, and `start` fails, as it does for a base that is not such a directory. Directories a crashed Runtime left behind are not removed. |

| `module_host` | Absolute path of the `logos-module-host` program (DECISIONS G264, I91), which runs each `hosted_dynamic` instance in a process of its own (below, "Module Hosts"). It is protected deployment input like the rest of this file (LOADER l.107-108), and is checked when the configuration is read: the path's last component is not a symbolic link, it is a regular file owned by the Runtime's user or by root, writable by its owner only, and executable by its owner. Its directories are the deployment's to protect. Without it the Module Loader does not advertise `hosted_dynamic` and a `hosted_dynamic` module or declaration is refused ("hosted_dynamic needs module_host"). On Windows it needs the `logos.local.unix-stream` profile (a build G333 lists), and the checks are its DACL's: owned by the Runtime's user, SYSTEM, Administrators or TrustedInstaller, and writable by no one else. |
| `module_host_env` | The names of the environment variables every Module Host gets, each with the value the Runtime's own process has when `start` runs (a name it does not have is left out). Each name is 1 to 128 bytes, without `=`, listed once; the list is not empty when present. Nothing else of the Runtime's environment reaches a host, not even `PATH`. Typical entries are a sanitizer's options or `TZ`. |
| `allow_core_dumps` | Optional; default false. Whether the processes this Runtime starts may dump core (DECISIONS G795). False: each Module Host and `logos_remote` process turns its own core dumps off before it loads a module or receives a key (below, "Module Hosts"), and their command lines are as they were before the field existed. True: each gets the argument `--allow-core-dumps`, keeps the limits it inherits and writes one warning line to standard error. It is for debugging only: a core image can hold marked values and keys. It does not change the embedding application's own process ("What the host can expect", "Core dumps"). No effect on Windows. |

Each deadline is 1 to 3600000 milliseconds. Paths must be absolute, so their meaning does not depend
on the host's working directory. A direct-static build, as Android's and iOS's are, refuses
`module_host` and `remote_program` (below, "Direct-static builds").

### `policy`

The Runtime's authority policy (RUNTIME §9 l.1545-1547): it decides Runtime Control, lifecycle, route
and observation requests, including those of the bootstrap. Two kinds:

- `allow-all`: every request a module makes through its Runtime Control binding is allowed. This is
  the internal policy RUNTIME l.1547 permits "for local trusted deployments": use it only when every
  configured module is code the host trusts with the whole Runtime. It must be written explicitly;
  nothing is allowed by default (RUNTIME l.1590, l.1598).
- `capability-authority`: the listed instance `authority` of the Capability Authority module decides
  (RUNTIME §9; CA; DECISIONS I85), from `policy`, an `lcn.authority_policy` value
  (`docs/AUTHORITY-POLICY.md`). `evaluation_deadline_ms` bounds how long a request waits for its
  decisions, from when it is queued for evaluation: 1 to 60000, default 5000, and below
  `startup_deadline_ms`. With `recovery: true` the bootstrap rules apply again after the authority is
  lost, so the orchestration instance can recover it (RUNTIME l.1590-1596); default false.

  Checked at `create`: `authority` names a listed instance whose `module` is
  `logos_capability_authority` and whose implementation is the `direct_static` binding
  `logos_capability_authority`; its `primary_contract`, when given, is the pinned Capability Authority
  contract, and when absent it is set to that contract, so the authority instance has a provider
  record like any provider (RUNTIME l.156-164, l.1349-1350, l.1563; DECISIONS I88; the realized
  contract is checked again when the instance is bound, and the Runtime never binds an authority
  instance without a provider record); it has a
  `state_assignment`; `runtime.store_dir` and `runtime.state_root` are set; and `policy` loads as the
  authority will load it. The orchestration instance cannot be the authority, since its module name
  is outside the reserved prefix. What the host can expect under this kind is below ("Under
  `capability-authority`").

Any other kind is rejected with "this policy kind is not supported yet".

### `permissions`

The permission profile and the protected provisioning of new instances' permission settings (RUNTIME
l.1511, l.2450-2532; DECISIONS I93, G110, G279; `docs/PERMISSIONS.md`). Absent: no profile is selected,
and every instance has the constant settings of "Permission settings in direct mode" below (DECISIONS
G229). Present:

| Field | Meaning |
|---|---|
| `profile` | A profile this library ships: `logos-core-nim.permission-profile.v1` (`host-ambient` only), `logos-core-nim.permission-profile.v2` (adds the desktop sandbox permissions `fs-read`, `fs-write`, `net-outbound`, `net-listen`, `process-spawn`, `resources`), or `logos-core-nim.permission-profile.v3` (adds `logos-core-nim.display`, DECISIONS G1134-G1136). Under `capability-authority` the authority gets the same profile, so a policy can name permissions (`docs/AUTHORITY-POLICY.md`, `docs/PERMISSIONS.md`). |
| `initial` | The settings a new instance is created with (RUNTIME l.2470): the entry naming its `instance`, else the entry for its `module` without `instance`, else `default_package_permissions` (for a non-`sandbox` package-backed instance when set; `sandbox` package-backed instances without an explicit `initial` entry start at revision 1 with `[]`, DECISIONS G1139), else revision 1 with no permission (l.2468). Never its `requested_permissions` or a declaration (RUNTIME l.2470). Each entry's `permissions` is ascending by permission name, names only permissions the profile defines and the Runtime enforces, with constraints the definition admits, and may be empty, so an instance entry can withdraw what its module's entry gives. |
| `default_package_permissions` | Optional protected fallback initial settings applied to any non-`sandbox` package-backed instance that has neither an instance entry nor a module entry in `initial` (Batch D4/D1; DECISIONS G694, G1139). `sandbox` package-backed instances omit this fallback so `host-ambient` does not fail enforcement. Checked with the same ordering, definition and constraint rules as `initial[*].permissions`. |

Checked at `create`, each failure `LOGOS_ERR_INVALID_PARAMS` naming the entry: entries are unique by
module and instance; an `instance` names a listed instance of that `module`; no entry names the Module
Loader's module or instance, whose settings are its construction's (DECISIONS G253); and the
orchestration instance, and under `capability-authority` the authority instance, are provisioned with
host-ambient, since bring-up starts them through the same admission as any instance (DECISIONS G284).
These entries apply only when an instance is created: an instance the store already holds keeps its
saved settings ("Persistent Runtime state").

**A trap.** An authorized `update_permission_settings` that removes host-ambient from the orchestration
or the authority instance stops it at once (reconciliation), and makes every later bring-up fail with
`LOGOS_ERR_NOT_AUTHORISED` until the settings are replaced. The library leaves that to the host's
policy: do not grant settings administration of system instances (logosd's system rules do not:
daemon/docs/DAEMON.md §5).

### `orchestration`

The `instance` of the one listed module that holds the orchestration role (RUNTIME l.178-183;
DECISIONS G53). The role follows this field only: no module name confers it (RUN-0785), and the
module's name must not start with the reserved `logos_` prefix. The orchestration instance may not be
an ordering `dependent`, since nothing starts its prerequisites before bootstrap.

### `modules`

Each entry is one module instance and the resolved module facts it is created from (RUNTIME §8). All
are created at `start`, in this order, as `unloaded` with execution intent `uninitialized`; only the
orchestration instance is started by the Runtime. With a `store_dir`, an instance the store already
holds is not created again: it keeps its state and intent (below).

| Field | Meaning |
|---|---|
| `instance` | The instance's protected `module_instance_id`, unique in the configuration. Names of the form the Runtime gives what it creates (`m-`, `s-` or `p-`, 32 lowercase hexadecimal digits, `-`, a decimal number) are refused, here and as `state_assignment`. |
| `module` | The flat runtime module name (RUNTIME §1.3). |
| `implementation` | `direct_static` with a `binding` identifier the host registers with `logos_runtime_register_binding` before `start`; `direct_dynamic` with an `artifact` (`id`, absolute `local_path`, BLAKE3-256 `hash`), verified against the exact bytes before mapping; `hosted_dynamic` with `placement: "process"` and an `artifact`, verified the same way and mapped in a Module Host process of its own (needs `runtime.module_host`; below, "Module Hosts"); or `package` with `placement: "process"` and an exact `package` pin (`{ package, version }`, validated as a package name and SemVer 2.0.0 version; needs `package_manager` and `runtime.module_host`, DECISIONS G691). A package-backed entry supplies no `primary_contract`, `implements`, `extends`, `requires`, `requested_permissions` or `configuration` — those come exclusively from an authenticated Package Manager `get_runtime_handoff` before every start, restart and recovery (G351, G692) — may not name a reserved `logos_*` module, the orchestration instance or an `artifact_adoption` target, and may still carry `state_assignment` and `provisioned_configuration` (validated against the handoff's configuration schema on first resolution). A static binding no entry names is kept until `destroy`; one a new instance names but never registered makes `start` fail with `LOGOS_ERR_INVALID_PARAMS` before anything runs, and a retained instance whose binding is no longer registered starts up mismatched (below, *Instances and the configuration*). A hosted implementation never names a static binding (RUNTIME l.1440-1441), and `sandbox` and `container` placements are not offered. |
| `primary_contract`, `implements`, `extends` | Expected contract commitments: the primary concrete contract, the implemented interfaces, and the earlier contracts that the module's contracts extend (COMMITMENT §9.1). They are checked against the call-surface descriptor the implementation reports at binding and prove nothing on their own (RUNTIME §8 l.1340-1343). Once one is stated, an omitted `primary_contract` means none and an omitted `implements` or `extends` means empty, and all three must equal the descriptor's exactly, so a module that implements an interface or extends a contract needs every one listed (INTERFACE l.1717; DECISIONS G393). With neither `primary_contract` nor `implements` the instance declares no contract and has no provider record. Implemented and extended commitments are unique over both arrays, and `extends` needs `primary_contract` or `implements` (DECISIONS G394). |
| `requires` | Provider requirements: a contract and a cardinality, each entry naming a distinct contract. They select and grant nothing. |
| `requested_permissions` | Module-declared policy inputs, as in a package manifest (PM §4): names unique, `constraints` one deterministic-CBOR value. They grant nothing. |
| `state_assignment` | The instance's state assignment id, `[A-Za-z0-9._-]`; no two instances share one (RUNTIME §8 l.1383). |
| `configuration` | The module's configuration declaration (CONFIG §2): one deterministic-CBOR `logos.module_configuration.configuration_declaration`, its schema binding and an optional package default. See *Module configuration* below. |
| `provisioned_configuration` | This instance's protected configuration value (CONFIG l.142; DECISIONS G141): one complete value of the binding's root, at most 8 MiB. It needs `configuration`, except on a `strategy: "package"` entry, where it is validated and staged once the first Package Manager handoff supplies the configuration declaration. |


### `ordering`

Lifecycle-ordering constraints (RUNTIME §3.7): a `dependent` starts only once its `prerequisite` is
`ready`. Both must be listed instances; a constraint may not name one instance twice, and the
constraints may not form a cycle. A start or recovery of a dependent whose prerequisite is not `ready`
returns `LOGOS_ERR_NOT_READY`. When the prerequisite is not in an accepted start either (it is
`unloaded`, `stopping` or `error`), an `unloaded` dependent reports `prerequisite-unavailable`
(RUNTIME l.3613), and the Runtime marks every `unloaded` dependent with `requested` intent so as soon
as a change leaves its prerequisite in that condition. A prerequisite in an accepted start (`loaded`)
makes the dependent wait without a failure. The classification stays until the dependent's next
accepted start or its explicit stop (DECISIONS G359, interim).

### `declarations`

What a module may create at run time with Runtime Control `create_module` (RUNTIME l.3480-3503;
DECISIONS G55): for each module name, the one accepted declaration, with the fields of a `modules`
entry except `instance`, `state_assignment` and `provisioned_configuration` (a provisioned value
belongs to one instance, never to a module name: RUN-0923). No two declarations name one module. A
`direct_static` declaration names a binding the host registers, or `start` returns
`LOGOS_ERR_INVALID_PARAMS`: a declaration is input for new instances, so it must be edited when a
build drops its binding, while a retained instance on that binding starts up mismatched (DECISIONS
G243 as changed). With `persistent_state: true` each created instance gets a fresh state
assignment of its own (`s-…`), which needs `state_root`.

- `create_module` for a module with no declaration (and no in-process runtime pin set via `runtimeSetPackagePin`) is refused with `declaration-unavailable` to a caller authorized to create the module and `LOGOS_ERR_NOT_AUTHORISED` to any other, and creates nothing (RUNTIME l.3480-3490; DECISIONS I108). For a package-backed declaration (form `(a2)`) or an in-process runtime pin (form `(b)`, `runtimeSetPackagePin` / `runtimeClearPackagePin`, affecting only subsequent creations; DECISIONS G691, G693), `create_module` requests an authenticated Package Manager handoff first; if the Package Manager is not ready, the pinned package is not installed, or the handoff is refused or invalid, `create_module` answers `declaration-unavailable` without creating or retaining any instance (DECISIONS G695).
- A created instance is new each time: a fresh id (`m-…`), `unloaded`, intent `uninitialized`. It
  keeps the declaration it was created from. Changing a declaration in a later configuration changes
  later creations only (RUNTIME l.3490).
- The request key belongs to the requesting module: the same key and module give the same instance
  again, for as long as that instance is known (across restarts too); the same key with another
  module is `LOGOS_ERR_INVALID_PARAMS`. Retiring the instance frees the key.
- Creating grants nothing: the new instance is started with its own `start_module` authorization.

### `call_audit`

Call audit (CA §9, §9.1; DECISIONS I85): `call_records` is the capacity of the in-memory ring of call
records, 1 to 1000000, default 4096; `admission_call_records` is that of the ring for the calls of
Open Admission consumers, the same range, default 1024; `evidence` names the call-evidence signing key, a `kid` of 1 to
128 bytes and the absolute path of its secret key file. `evidence` needs `runtime.store_dir`, so the
evidence names the same Runtime across starts.

- **What is recorded.** Under `capability-authority`, a policy `allow` with `commitment`
  (`docs/AUTHORITY-POLICY.md`) makes each call it authorizes leave one `call` record after its
  outcome: the decision applied to that call, the consumer, the call scope and the retained request
  and response commitments, computed by the Runtime from the typed values (CA §9). The other policy
  kinds retain nothing, so they leave no records.
- **Retention.** The newest `call_records` records, in memory, the oldest dropped first, lost at
  exit. The newest `admission_call_records` of Open Admission consumers are kept beside them: whoever
  reaches such a listener can call as often as the policy lets them, and drops no other record by it; the authority's own audit is separate. An in-process host reads them with `auditRecords(rt)`,
  each with its index, which counts the records appended since `start`, from 0.
- **Keeping them elsewhere.** An in-process Nim host can also be handed each record as it is retained:
  `runtimeSetCallRecordSink(rt, sink, data)`, set before `start` (`LOGOS_ERR_NOT_READY` once a start was
  attempted; `LOGOS_ERR_INVALID_PARAMS` for a nil handle or sink), calls `sink(data, index, bytes)` on
  the thread that appended the record, after the ring holds it and outside the ring's lock. The sink
  must return at once and never call into the Runtime; `bytes` is valid during the call only. It has no
  C export (DECISIONS G304). logosd's call-evidence store is one (`daemon/docs/DAEMON.md` §9).
- **Marked payloads.** A `_sensitive` payload is never retained: a call whose decision would retain one
  is refused with `LOGOS_ERR_NOT_AUTHORISED` before dispatch (INTERFACE l.377). Write `commitment`
  rules that do not cover such methods, or that retain only their unmarked side.
- **Exporting evidence.** `exportCallEvidence(rt, index)` signs one retained record as a
  `logos.call-evidence.cose-sign1-slh-dsa-sha2-192s` container (CA §9.1): the complete record, no
  proofs, this Runtime's `runtime_instance_id` as producer. It is the protected export integration
  (CA l.1360-1372): calling it is the host's decision to disclose that complete record to whoever
  receives the container, and which records, how many and to whom are the host's to decide. A record
  no longer retained cannot be exported. A container is a signed statement, never authorization
  (CAP-0256). There is no C export yet.
- **The key.** `nim c -r tools/evidence_keygen.nim /abs/path/evidence.key` writes a fresh key (FIPS
  205 key generation): a new 96-byte file of the current user, mode 0600 before the key is written,
  never overwriting one; it prints the 48-byte public key in hex. `create` reads the key file: an
  absolute path to a regular file (not a symbolic link) owned by the process user with mode 0600,
  exactly 96 bytes, whose public half its seeds derive;
  otherwise `LOGOS_ERR_INVALID_PARAMS` with "call_audit.evidence: …". On Windows (DECISIONS G752) the
  file is made, and checked, as the store's directory is ("Persistent Runtime state"): the user alone in
  a new file's access list; a file that someone other than that user, SYSTEM, Administrators or
  TrustedInstaller owns, has any right in or may replace is refused, and
  `icacls <file> /inheritance:r /grant:r "%USERNAME%:F"` makes it private. The key is held in memory until
  `destroy` overwrites it and is never logged. Use it for call evidence only, never as a package
  signing key (`lcn-pkg keygen` makes those), a TLS key or a key of another algorithm (CAP-0401).
- **Verifiers.** Give each verifier the `kid`, this Runtime's `runtime_instance_id` and the public key
  as protected trust input: a kid names one Runtime and one key, and two keys never share a kid
  (CAP-0226 to CAP-0229). In process, `verifyEvidence` with an `EvidenceContext`
  (`runtime/evidence.nim`) verifies a container.
- **Rotation.** Generate a key under a new `kid`, give verifiers the new mapping, change
  `call_audit.evidence` and restart. Containers already exported verify while a verifier keeps the
  old kid; revoking it there rejects all of them (CAP-0231).

### `routing`

Routing selection (RUNTIME §4.2 l.842-881; DECISIONS I90, G254): whether a route between two
modules of this Runtime is direct or uses local transport. Each rule names a `callee` (the provider's
module name), a `mode` (`direct` or `local-transport`), and optionally a `caller` (the consumer's module
name; absent: any consumer). For a route, the rule naming both its consumer and its provider wins, then
the rule for any consumer; with no matching rule the route is direct, as in every configuration without
`routing`, unless one of its ends runs in a Module Host: then it is `local-transport` (RUNTIME
l.2916; DECISIONS G272). The mode is fixed when the route is established: `renew_route` keeps it,
and routes already established are never moved (RUNTIME l.879).

- Events on a direct route (INTERFACE §2.5, §2.8; DECISIONS G176): a provider's `publish` runs each
  subscriber's handler on the publishing thread before it returns. When another thread is running a
  subscription's handler, the delivery is not waited for: a copy of the event is queued, and that
  thread runs the queued deliveries in publication order before it lets the subscription go, each
  decided afresh (a scoped event whose call has returned by then is not delivered). A handler that
  publishes into its own subscription while deliveries wait for it takes its place behind them: its
  publish runs them and then its own delivery before it returns. Each subscription
  queues at most 1,024 deliveries or 16 MiB of event data, whichever comes first (its first queued
  delivery is taken whatever its size); one more ends the subscription at once, so nothing published
  after it reaches the handler: its queue is discarded, the
  Runtime records the diagnostic "subscription *id* to *event* on route *route* ended: its delivery
  queue reached ...", and the handle reports the end with `LOGOS_ERR_MODULE` to the handler registered
  with `observe_subscription_end`, once, on an event worker (INTERFACE l.1469-1481). The bound limits
  the queue, not how long the thread that holds it spends running it: a publication that reaches a
  handler which itself publishes into busy handlers may run many deliveries before it returns.
- Two rules for the same `caller` and `callee` are refused, as is a rule naming the Module Loader
  (`logos_module_loader`) as caller or callee (every route to the Loader is refused, G251) and a rule
  whose callee is `logos_runtime_control`, which is not a provider.
- A `local-transport` rule whose callee is `logos_capability_authority` is allowed: an ordinary
  consumer's route to the authority is then served over a socket like any provider's. The Runtime's own
  policy evaluations stay direct.
- `local-transport` is refused on platforms without the `logos.local.unix-stream` profile: a Windows
  build that G333 does not list (TRANSPORT §8.2.1), and iOS, whose listeners' listening state no
  supported API reads (TRANSPORT §8.2 l.1106; DECISIONS G904).
- A `direct` rule naming, as callee or as caller, a module this file places `hosted_dynamic` is
  refused ("routing: the direct routing rule ... names ..., which is hosted_dynamic"): a direct route
  needs one address space. For a hosted instance no configuration named (a `create_module` one),
  `establish_route` under such a rule is `LOGOS_ERR_NOT_READY` with that reason (DECISIONS G272).
- A transported route to a provider has the Runtime serve that provider at an endpoint under
  `runtime.endpoint_dir`, created when the first such route to its realization is established; the
  provider's code still runs in the Runtime's process (DECISIONS G257). The consumer's
  `establish_route` and `renew_route` answers carry the route's `invocation` descriptor with a one-time
  ticket; no other answer, list, event, record or diagnostic does. A replay of the same request key
  returns the route without `invocation`: renew it for a new ticket (DECISIONS G255).
- When such a route ends, its unused tickets die with it, and its sessions end by cause (DECISIONS
  G260): a revocation or expiry answers each call in flight `NOT_AUTHORISED`, then the session closes
  with ProtocolError `NOT_AUTHORISED`; `close_route`, a provider stop or shutdown refuses new calls
  `NOT_READY`, lets calls in flight finish within `stop_deadline_ms` (or the shutdown grace), then
  closes with ProtocolError `NOT_READY` (TRANSPORT l.977). A consumer whose provider ends a session
  that way sees `NOT_READY` on its handle.
- A consumer's `materialize_route` on such a route connects to the endpoint with the route's ticket
  and returns once the provider holds the session. One ticket opens one handle: a further handle on the
  same route needs `renew_route` first, and a handle whose connection failed is not retried
  (DECISIONS G258). A handle whose connection is lost while its route lives gives `LOGOS_ERR_TRANSPORT`
  until it is released (G256); the route stays ready.
- Events through such a handle (DECISIONS I90, part 4b-2c): `subscribe` returns once the provider's
  Runtime activated the subscription, and a handler runs on one of the Runtime's event workers after
  its Event arrives, not on the publishing thread, one at a time per subscription and in the order
  the Events were published. A provider's `publish` returns once each subscriber connection has its
  Event, not once the handlers ran. What happens when a subscriber does not keep up, or an Event is
  too large for it, is under "Event output" below. A subscription the provider ends (its authority
  to receive ended) is reported once through the handle's `observe_subscription_end`, on an event
  worker, when a handler is registered at that moment; release of the handle suppresses a report not
  yet begun and waits for one that runs (DECISIONS G225).

#### Event output

A provider's publish callback returns only the publisher-side result: `LOGOS_OK` for an event its
own contracts declare with a payload of that event's type, `LOGOS_ERR_INVALID_PARAMS` otherwise,
decided before any subscriber is tried; a failure for one subscriber route does not change it
(INTERFACE §5.2 l.3351; RUNTIME §7.3 l.1148-1149; DECISIONS I106). So a transported subscriber that
cannot take an Event is handled at its connection (TRANSPORT §5.2 l.792-805, §2.1 l.382-385; RUNTIME
l.1150; DECISIONS D3 (a), G165, G261):

| Condition | Action |
|---|---|
| The Runtime's pending output, Response and Event payloads not yet written across all connections, is at `transport.max_pending_output_bytes` | The publishing thread waits until there is room, with no finite bound and no lock held. A payload larger than the whole budget passes once the budget is empty. |
| One subscriber connection's output is at `transport.conn_output_bytes` because its subscriber does not read: its handlers hold `transport.caller_undelivered_bytes` of Events undelivered, so its Runtime stops reading | That connection is closed with ProtocolError `TRANSPORT_ERROR`. Every subscription on it ends; the handle reports `LOGOS_ERR_TRANSPORT` and its route stays ready (renew it for a new handle). Other subscribers still get every Event. |
| An Event is larger than the subscriber's frame limit (`transport.frame_limit`) | Nothing of it is written there; that connection is closed with ProtocolError `TRANSPORT_ERROR`, as above. Other subscribers, direct or transported, get it. Through an invocation's scoped `publish`, which has a result, it is `LOGOS_ERR_MODULE` instead and the connection stays. |

No committed Event is discarded silently: an Event is either written to the connection or the
connection is closed.

### `transport`

The limits of the transport I/O thread (TRANSPORT §5.2, §8.6; DECISIONS I90), which runs only when a
`routing` rule selects `local-transport`. Every field is optional; an absent one keeps its default.

| Field | Meaning | Default |
|---|---|---|
| `frame_limit` | The largest frame this side accepts and the largest it assumes the peer accepts, in bytes; at least 16777216 (TRANSPORT l.371). Raising it raises the buffers below that must hold one maximal frame, unless they are given too. | 16777216 |
| `hello_timeout_ms` | How long a whole Hello exchange may take (1 to 3600000). | 10000 |
| `write_stall_timeout_ms` | How long a connection may have output pending with no byte written before it is closed (1 to 3600000). | 30000 |
| `max_pending_output_bytes` | Response and Event payload bytes submitted by provider code and not yet written, across all connections: a publisher past it waits (TRANSPORT §5.2). | 67108864 |
| `conn_output_bytes` | One connection's committed output, in bytes. | 2 × `frame_limit` + 65536 |
| `caller_undelivered_bytes` | Per connection, Event bytes received and not yet delivered to the subscriber. | 33554432 |
| `max_inbound` | Accepted connections, pending Hellos included. | 1024 |
| `max_outbound` | Outbound connections. | 1024 |
| `max_calls` | Per connection, calls a consumer may have outstanding. | 1024 |
| `max_in_flight` | Per connection, Requests a provider may be executing. | 1024 |

A value the I/O thread cannot run with is refused with `LOGOS_ERR_INVALID_PARAMS` and "transport: …"
naming the limit. The payload depth is `runtime.max_payload_depth`; there is no separate one.

### `state_transfers`

A replacement instance's state, taken from the instance it replaces at the next `start` (DECISIONS
G92 as re-decided 2026-11-15, I96, G306; RUNTIME l.3411-3418). Each entry is one authorization,
applied once; below, "State transfer to a replacement instance", says what happens. Optional; when
present, not empty, and only with `store_dir` and `state_root`.

| Field | Meaning |
|---|---|
| `from` | The instance replaced: one the store knows, running or retired, and not listed in `modules` (RUNTIME l.3446). |
| `to` | The replacement: listed in `modules` with its own `state_assignment`, and new to the store. |
| `mode` | `move` (the source's directory becomes the replacement's) or `copy` (the replacement gets a copy and the source's directory stays as it was). Required: there is no default. |
| `max_bytes` | `copy` only: the most the copied tree's files may hold, 1 to 2^40; 1 GiB when absent. |

An instance is the `from` of one entry at most and the `to` of one entry at most. Neither side may be
the Module Loader's instance or the Capability Authority instance, and `to` may not be a
Runtime-assigned name (`from` may name an instance created by `create_module`, live or retired, that
kept a state assignment). Anything else is refused at `create` with `LOGOS_ERR_INVALID_PARAMS` and
"state_transfers: …".

### `package_manager`

The instance that holds the Package Manager responsibility (RUNTIME l.293; DECISIONS G490), named
as `orchestration` and `policy.authority` name theirs. Optional. It must be a listed instance of the
module `logos_package_manager`, `hosted_dynamic` with placement `process` (a direct one would share
the Runtime's process, PKG-0006), and neither the orchestration nor the authority instance; otherwise
`create` refuses with "package_manager names no instance in modules", "package_manager's module is
not logos_package_manager", "package_manager must be a hosted_dynamic instance with placement
process", or "package_manager names the orchestration instance" / "… the authority instance".

The mark is the only way a hosted module gets the reserved `logos_` prefix: the Runtime tells that
instance's Module Host (the carrier's `init` has `system: true`), the host accepts its name and the
`logos.` rules of its contracts, and the Runtime completes its probe as a system binding, which
accepts the reserved call surface. Without the mark a hosted module with a reserved name is refused
by its host, as before. logosd writes the mark for the instance it composes ([DAEMON.md](https://github.com/logos-co/logosd-nim/blob/master/docs/DAEMON.md)
§3, "The derived host configuration").

### `artifact_adoption`

The instances whose retained record may take a new artifact hash at a `start` (DECISIONS G505).
Optional; when present, not empty. Each id is listed once and names a `direct_dynamic` or
`hosted_dynamic` instance in `modules` that is neither the orchestration nor the authority
instance; otherwise `create` refuses with "artifact_adoption is present but empty", "artifact_adoption
names … twice", "… which is not in modules", "… which is not a dynamic instance", or
"artifact_adoption names the orchestration instance" / "… the authority instance".

Listing an instance is the host's assertion that a new library under the same artifact id keeps that
instance's state, grants and settings: any embedding host may make it, not only logosd. At `start`,
a listed instance whose retained declaration differs from the configured one only in the artifact's
`hash` keeps its id, state assignment, state, settings and grants; its record takes the new hash
(and, as for any instance, the configured `local_path` and permission reasons) in one durable write
before anything runs, and a diagnostic names the instance, the artifact id and both digests. The
Module Loader then checks the bytes against the new hash at each realization, as for any artifact.
Every other fact still has to be equal: a changed artifact id, `hash_suite`, strategy, placement,
contract, `requires`, permission or configuration declaration is refused as for an unlisted instance
("Persistent Runtime state", below), with "the configured artifact id is …, the retained one …" or
"… this session cannot be upgraded in place (G505)". logosd lists the instances it composes itself,
`lcn_call` and `package_manager`, and never an operator's ([DAEMON.md](https://github.com/logos-co/logosd-nim/blob/master/docs/DAEMON.md) §3).

### `stop_deadlines`

Stop deadlines per module or per instance (RUNTIME l.3699; DECISIONS G561). Optional; when present,
not empty. Each entry has `deadline_ms`, 1 to 3600000, and exactly one of `module` and `instance`.
An instance's stop deadline is the entry naming the instance, else the entry naming its module, else
`runtime.stop_deadline_ms`; a module entry also covers instances created later through
`create_module`. Each module and each instance is named at most once, an `instance` entry names an
instance in `modules`, and no entry names the Module Loader; otherwise `create` refuses with
"stop_deadlines is present but empty", "a stop_deadlines entry names exactly one of module and
instance", "stop_deadlines names module … twice" / "… instance … twice", "stop_deadlines names
instance …, which is not in modules", "stop_deadlines names the reserved Module Loader", or
"stop_deadlines module … deadline_ms must be 1 to 3600000 milliseconds".

The figure bounds what `stop_deadline_ms` bounds: an explicit `stop_module`, an enforcement stop
(a permission replacement, a revoked authority), the route drains of the stopping instance, the
cleanup of a failed instance's routes, and the host kill after an expired configuration hook. These
are deployment figures: no package, manifest or module names its own. What a stopping instance still
waits for is failed min(1 s, a quarter of what is left) before the deadline: the calls on its remote
Runtime Control bindings (DECISIONS G575) and those on its routes to providers in another process (G260).
So a stop deadline under 4 s leaves the module a quarter of it after a call that does not answer. A call
into a provider in the same process runs on the module's own thread and cannot be ended. Under
`shutdown_grace_ms` the margin holds for the remote calls only: a route call to a provider in another
process is failed when the grace ends, and then every Module Host is ended too.

**Inside a Runtime shutdown no stop deadline is applied** (RUNTIME l.3700, l.3723, l.3732): the one
`shutdown_grace_ms` bounds every release, and a module late in `ordering` gets what is left of it, not
its own figure. Two stops keep theirs: a stop accepted before the shutdown, and an enforcement stop
during it.

### `protected_inputs`

Protected construction input for one instance (DECISIONS G400; RUNTIME l.1600-1601): bytes only the
embedding host sets, which the instance reads at its initialization. logosd uses it to hand the
Package Manager its `lcn.pm_input` ([DAEMON.md](https://github.com/logos-co/logosd-nim/blob/master/docs/DAEMON.md) §3). Optional; when present, not empty.

| Field | Meaning |
|---|---|
| `instance` | An instance listed in `modules`, with a `state_assignment`. At most one entry per instance. |
| `input` | 1 byte to 16 MiB, passed as they are. |

At each realization attempt the Module Loader writes `input` to `<state_dir>/.lcn-protected-input`
(below, "The Module Loader"); the module reads it during `_MODULE_init`. It is not configuration: no
Runtime Control method reads, replaces or applies it, `create_module` cannot carry it, and it is never
in a record, an error, a log line, an event or a carrier frame. A refused entry is `LOGOS_ERR_INVALID_PARAMS`
at `create`, with "protected_inputs: <instance> is not listed in modules", "… has no
state_assignment" or "… has two entries"; the message names the instance, never the bytes.

**Not for secrets.** The bytes pass through a file in the instance's state directory, which backups
and state copies may read while it exists, and which any process of the Runtime's user can read or
replace. Use it for input that must not be changed by a module or a Runtime Control caller, not for
input that must stay unread.

### `remote`

The remote trust snapshot and the deployment's listener and export records (RUNTIME §9.3.9; DECISIONS
G125 (b), G408, G412, G414). On desktop, an embedding host such as logosd's compose supplies
`remote.snapshot`, `runtime.remote_program`, and the in-process remote hooks ([REMOTE.md](REMOTE.md)).
On mobile / direct-static builds (`lcnInProcessRemote`, enabled by default with `lcnDirectStaticOnly`),
the host may instead configure `remote.in_process` to run `logos.remote.tls-tcp` in-process inside
`liblogos_runtime` with zero spawned helper processes:

- **Trust snapshot (`snapshot` XOR `snapshot_file`):** Exactly one must be present. `snapshot_file`
  names a regular, non-symlink file owned by the current user with mode `0600` (POSIX) holding one
  deterministic-CBOR `lcn.rch_snapshot`.
- **In-process credentials (`remote.in_process`):**
  - Requires a build with `lcnInProcessRemote` (desktop default refuses it so desktop `liblogos_runtime`
    and `logosd` stay free of `libssl`, G409), `policy.kind == "capability-authority"` (`allow-all` is
    refused), BOTH `runtime.store_dir` and an explicit canonical lowercase UUIDv4
    `runtime.runtime_instance_id`, and is mutually exclusive with `runtime.remote_program`.
  - `key_file` names a regular, non-symlink file owned by the current user with mode `0600` holding a
    PKCS#8 DER ML-DSA-65 private key whose SPKI matches the certificate. The key must be in the form that
    holds the 32-byte seed alone (RFC 9881): OpenSSL (3.5 or newer) writes the seed together with the
    expanded key by default, which is refused, and writes this form with
    `openssl genpkey -algorithm ML-DSA-65 -provparam ml-dsa.output_formats=seed-only -outform DER -out key.p8`
    (`openssl pkey` with the same `-provparam` converts a key). The file's raw bytes are wiped after
    loading and the in-memory `MlDsa65Key` is freed on `logos_runtime_destroy`.
  - With `key_file`, exactly one of `certificate` (inline DER bytes) or `certificate_file` (regular non-symlink
    DER file, owned by the current user, not group/world-writable) must be present.
  - **Without a key (G1540):** an app that only connects to providers for everyone leaves `key_file` and the
    certificate out: `in_process: {}`. Under Open Admission the connecting side shows no certificate (TRANSPORT
    §8.4.3). One of the two alone is refused (`LOGOS_ERR_INVALID_PARAMS`). Without them:
    - an enabled listener and a facade with `started: true` are refused when the configuration is read, and with
      `LOGOS_ERR_TRANSPORT` when Runtime Control turns one on later;
    - `connect_remote` to an address of `logos.remote.tls-tcp` is refused with `LOGOS_ERR_NOT_AUTHORISED` before
      anything is sent, whether the target is enrolled or not;
    - each of these errors names the key and the certificate as what is missing.
  - **An app that gets a key later (G1540)** keeps its store, its modules' state and its `runtime_instance_id`. Give
    `key_file` and the certificate at the next start, and add the enrollments to the snapshot. Its trust mark is there
    already, so that start is no first start of remote (G1002, below). The Runtimes that the app should reach then
    enroll it with the new key. Nothing that it did before under Open Admission is tied to the key, and a later start
    without the key only loses the mutual connections.
  - Both `logos.remote.tls-tcp` and `logos.remote.open.tls-tcp` are supported (`quic` listeners and `quic`
    facade targets are refused).
  - **Durable trust continuity and exposure persistence (`store_dir`):** Before the snapshot becomes
    effective at `logos_runtime_start`, `liblogos_runtime` validates the snapshot against
    `<store_dir>/remote-trust-mark.cbor` (rejecting snapshot rollbacks, same-revision conflicts, omitted
    retained enrollments, and enrollment-revision rollbacks; synthesizing `conflicting` on same-revision
    conflicting records at a higher snapshot revision, G408) and persists the updated mark atomically
    under the exclusive store lock. Runtime Control `set_remote_listener` and `set_provider_export`
    disables are persisted to `<store_dir>/remote-exposure.cbor` and re-applied on restart (G412).
  - **A missing trust mark (`trust_reestablish_revision`, G1002):** a start finds no
    `remote-trust-mark.cbor` because the store is new, because the retained trust state was lost, or
    because remote was turned on for a store that already existed (an app that ran without
    `remote.in_process` and adds it in an update: for a shipped app the likeliest). The store is new
    when `store_dir` did not exist, or held nothing but the lock file, when this
    start took the store lock; only then is the snapshot taken whole as a first start. Otherwise the
    start is refused (`LOGOS_ERR_INVALID_PARAMS`, naming the snapshot's revision) until
    `trust_reestablish_revision` names that revision; the start then writes the mark from the snapshot.
    The field is for a lost mark only: a start that carries it while the mark exists is refused
    (`LOGOS_ERR_INVALID_PARAMS`), so remove it after that start. So it never lets an older snapshot in, nor,
    after a later loss, another snapshot of the revision it named (two snapshots of one revision can carry
    different records, G1005). Deleting the whole store still resets the mark: that is
    what this rule accepts ([MOBILE.md](MOBILE.md) §4, [REMOTE.md](REMOTE.md)).
  - **Backup exclusion (required on mobile):** Mobile hosts must store `key_file`, `snapshot_file`, and
    `store_dir` in app-private internal storage excluded from OS backups (`isExcludedFromBackup = true`
    on iOS; Android Auto Backup disabled, `docs/MOBILE.md` §4). Keep `key_file` and `snapshot_file`
    outside `store_dir`: a file there means the store is never new, so the very first start is refused as a
    missing mark (G1002). The configuration does not refuse that layout.

A provider is reachable from another Runtime only through an enabled export through an enabled listener,
and only for a consumer the capability authority allows (G415).

A remote route (`remote-transport`, step 5-7a-3) has no setting here. Its `expires_at` is the end of its
authority decision's validity (RUNTIME l.2893-2896), and its ticket must be redeemed within 60 s
(TRANSPORT l.1023). For a decision with no validity end, core falls back to one hour from the decision
[IMPL]. The Capability Authority, the one decider of a forwarded consumer, never gives such a decision
for a route (l.3068), so the fallback is a backstop that no route reaches, and it never shortens the
authority's end.

### `builtin_orchestrator`

[IMPL; DECISIONS G954-G956] `true`: at `start` this library registers the static binding
`lcn_orchestrator`, its reference orchestration module (below), with the table a Nim host registers
(`orchestratorStaticSymbols()`) and no system mark. `false` is the same as absent: the host registers
the binding itself if it lists the module, as logosd does. It is for a host that cannot call Nim, such
as a C, Kotlin or Swift app that links `liblogos_runtime` on a phone. Each of the library's three
built-in modules is selected in its own way:

| Built-in | Binding | Selected by | The host's own registration of the binding |
|---|---|---|---|
| Module Loader | `logos_module_loader` | always: the bootstrap's (BOOTSTRAP l.292) | refused by `register_binding`: "binding logos_module_loader is reserved for the Module Loader" |
| Capability Authority | `logos_capability_authority` | `policy` of kind `capability-authority` | refused by `start`: "binding logos_capability_authority is this library's Capability Authority" |
| reference orchestrator | `lcn_orchestrator` | `builtin_orchestrator: true` | refused by `register_binding`, with `LOGOS_ERR_INVALID_PARAMS`: "binding lcn_orchestrator is this library's reference orchestrator, which builtin_orchestrator selects" |

- **It selects code, nothing else.** The role is `orchestration`'s alone (RUNTIME l.180-183): list one
  instance of module `lcn_orchestrator` on that binding, with its declaration and value as under
  "Registration" below, and name it in `orchestration`. Its grants are the policy's
  (`orchestratorNeeds`), which a bootstrap policy must name (RUNTIME l.1555); the flag implies none. An
  entry on the binding is checked at `start` like any static binding's. Without the flag, an instance on
  `lcn_orchestrator` that the host did not register fails `start` as before: "module instance … names
  static binding lcn_orchestrator, which is not registered".
- **`start` answers when orchestration is ready**, not the modules it starts (RUNTIME l.3838). A host
  that needs a module waits for its readiness.
- **Its diagnostics go to standard error** when no sink is set (DECISIONS G955): one write per line,
  each starting `lcn_orchestrator:`. A host that wants them in its log points standard error there
  before `create`. A sink a Nim host set (`setOrchestratorDiagnostics`) is kept. There is one sink per
  process.
- **A host that is not Nim** (DECISIONS G955):
  - **Build-time data only.** The module's declaration (`orchestratorDeclaration()`), its value
    (`encodeSettings`) and its grants (`orchestratorNeeds`) come from core's Nim code, run when the app
    is built, by a generator that writes the configuration document. There is no run-time path for
    such a host to build them.
  - **The generator and the library come from one core revision.** Otherwise a grant the library's
    module needs may be missing from the policy, and the module stays in bring-up.
  - **No preparation service (P7).** `logos_runtime_request_shutdown` runs no preparation, and a stop
    has none. The requester stops or shuts down whatever a report would say (G565), so nothing waits on
    it.
- **On a phone, the restart policy** (DECISIONS G956). The package default is back-off. An instance of a
  module that allows one instance per process lifetime (storage, delivery, rln) gets an override of kind
  `"disabled"` in the provisioned value. Its failure is then a diagnostic line, "*instance*: the
  restart policy is disabled: no recovery", and no `recover_module` follows.

### `core_version`

[IMPL; DECISIONS G1423] Rules that a tool made for one version of this library can load in another and
allow nothing there, or not what the app needs, and nothing says so. `core_version` turns that into an
error at `create`.

- **`create` compares it with the library's own version**, the `version` in `logos_core.nimble`, as text.
  If they differ it refuses the configuration with `LOGOS_ERR_INVALID_PARAMS` before it checks anything
  else in it: `core_version is "0.6.3", but this library is logos-core-nim 0.7.0: make the generated rules
  again with this version's lcn-app-config`.
- **Copy it, do not write it.** `lcn-app-config bridge` ([APP-BRIDGE.md](APP-BRIDGE.md)) writes it beside
  the rules it makes, and the app's generator copies it. A configuration whose rules are written by hand
  leaves it out, and nothing is compared.
- **What it does not see:** two commits of one version. An app pins a released library, so its rules and
  its library come from one release.

### `host_channels`

[IMPL; DECISIONS G1129-G1132] Optional array of named local socketpair rules (`lcn.app_host_channel`) that the Runtime opens between two hosted Module Host processes and delivers over their carriers (`lcn.carrier_channel_open` with `SCM_RIGHTS` on POSIX; not supported on Windows or direct-static builds).

| Field | Meaning |
|---|---|
| `name` | Channel identifier (`[a-z0-9._-]`, 1..64 bytes). |
| `module` | Initiating hosted module name (INTERFACE §1.5, never `logos_module_loader`). |
| `instance` | Optional initiating `module_instance_id` (when set, scopes the rule to that instance of `module`; must match `modules` if listed). |
| `target_module` | Target hosted module name (INTERFACE §1.5, never `logos_module_loader`). Cannot equal `(module, instance)`. |
| `target_instance` | Optional target `module_instance_id` (when set, scopes the rule to that instance of `target_module`; must match `modules` if listed). |
| `require_display` | Optional `true`: when set, requires `permissions.profile` `logos-core-nim.permission-profile.v3`, and the Runtime opens the channel only if the initiating instance's admitted permission snapshot (`get_execution_permissions`) holds `logos-core-nim.display` (in `placement: "sandbox"`) or `logos-core-nim.host-ambient` (in `placement: "process"`). |

- **Uniqueness.** Entries are unique by the 5-tuple `(name, module, instance, target_module, target_instance)`.
- **Symmetric pairing on Ready.** Whenever an instance `I` matching `(module, instance)` reaches `Ready` while an instance `T` matching `(target_module, target_instance)` is `Ready` — or `T` reaches `Ready` while `I` is `Ready` — and both are hosted processes on POSIX (direct instances are never paired), the Runtime creates one `AF_UNIX` `SOCK_STREAM` socketpair, sends one end to `I`'s host (`peer_module = target_module`, `peer_instance = T.id`) and the other end to `T`'s host (`peer_module = module`, `peer_instance = I.id`), and closes both parent ends unconditionally. Each host invokes its `lcn_member_hooks_t.on_channel` callback (`docs/HOST-PROGRAM.md` §6.3) on a dedicated delivery thread; the Runtime never inspects bytes on the pair.
- **Run-time updates.** An in-process embedding host may call `runtimeSetHostChannel` / `runtimeRemoveHostChannel` (`runtime/host.nim`, not exported from `liblogos_runtime`). Changes are module-wide (leaving configured instance-specific rules untouched), serialized on the Runtime thread, and apply to subsequent `Ready` transitions; they do not open channels retroactively for pairs already `Ready` nor close channels already delivered.

### `resource_folders`

[IMPL; DECISIONS G1133] Optional array of read-only, non-executable resource directories (`lcn.app_resource_folder`) assigned per module or per instance (`{ module, ? instance, path }`, unique per module or per `(module, instance)`, never `logos_module_loader`). An instance-specific entry takes precedence over a module-wide entry.

- **Validation and overlap exclusion.** `path` must be a canonical absolute directory (no symlink components, not `/`, `S_ISDIR`), and must not overlap (equal, ancestor, or descendant) `work_dir`, `store_dir`, `endpoint_dir`, `state_root` (except the read-only Package Manager carve-out `<state_root>/<pmState>/install/r/<32-lowercase-hex-rid>/a/<non-empty-subdir>` when `package_manager` has a configured `state_assignment`; DECISIONS G1139 — `fs-write` still excludes `state_root` unconditionally), any `state_dir`, any `fs-write` grant, the staged artifact directory, the host executable directory, or any host read-only path. Both the Runtime (`compileSandboxPolicy` / `validateResourceFolder`) and the host lockdown (`sandbox_linux.c`, `sandbox_darwin.c`) verify these invariants independently.
- **Sandbox enforcement.** On Linux Landlock and macOS Seatbelt, the sandbox grants read-only directory access (`fs_read` without execute; on macOS with explicit trailing `(deny file-map-executable ...)` and `(deny process-exec ...)`) even when `process-spawn` is granted (PM §9.3 l.1189). `sandboxSnapshotDigest` binds `resource_dir`.
- **Run-time updates.** An in-process embedding host may call `runtimeSetResourceFolder(rt, module, path)` (`runtime/host.nim`, not exported from `liblogos_runtime`). Changes are module-wide (leaving configured instance-specific entries untouched), validated via `validateResourceFolder`, serialized on the Runtime thread, and apply to subsequent starts.

### `host_groups`

[AMEND LOADER §6.1, RUNTIME §5.3; DECISIONS D32, G1300–G1306, I223] Optional array of protected host-group definitions (`lcn.app_host_group`) that allow multiple admitted `hosted_dynamic` module instances to share one Module Host process in `placement: "process"` on Linux, macOS and Windows.

| Field | Meaning |
|---|---|
| `name` | Unique group identifier (`1..128` UTF-8 bytes; matches `logos.module_loader.host_group`). |
| `placement` | Must be `"process"`. Every other placement (`"sandbox"`, `"container"`, etc.) is refused. |
| `program` | Optional host program name defined in `runtime.host_programs` (absent: `runtime.module_host`). |
| `members` | Non-empty array of member admission rules (`lcn.app_host_group_member`): each names a `module` (never `logos_module_loader`, `logos_capability_authority`, `logos_package_manager`, or the orchestration instance's module) and **exactly one** of `signer` (48-byte SLH-DSA public key for package-backed instances) or `bootstrap_digest` (32-byte BLAKE3 artifact digest for bootstrap/non-packaged instances). |
| `controls` | Optional group-wide permission controls (same shape as `permissions` settings; must be within the selected permission profile and never wider than any member's saved permission settings). |
| `allow_solo_fallback` | Optional `bool` (default `false`): when `true`, if Capability Authority returns a narrowed `Allow` omitting `host_groups` that satisfies `fitsSoloExecution`, or returns `azDeny` on the group request, Runtime permits solo `process` execution (performing at most one solo `host_group`-omitted re-evaluation on `azDeny`, blocked by module-wide explicit `deny` rules). |

- **Admission, shared fate, and isolation.** A member enters a group only when the group definition admits its module and signer/digest, its saved permission settings are at least as broad as the group's `controls`, and Capability Authority explicitly lists the group in `module_execution_scope.host_groups` (absent = no group permitted; denial names the group). Runtime passes each member its own carrier, listener, bindings, state directory, and Runtime Control identity (`RUN-A001`, `LDR-A012`), never claims containment or per-module device restrictions between group members (`CAP-A003`, `CAP-A004`), and never unmaps a member's library while the group Module Host runs (`LDR-A013`). Deployment configuration MUST place in one group only implementations whose native dependencies are ABI-compatible (`LDR-A014`).
- **Changed-definition rule & run-time updates.** An in-process embedding host may call `runtimeUpdateHostGroup` / `runtimeRemoveHostGroup` (`runtime/host.nim`, not exported from `liblogos_runtime`). A change of `controls` or `program` applies only to Module Hosts created after it: until the running one ends, no further module joins it. Every other change also applies to the running host (DECISIONS G1477). A member that the changed definition no longer admits stops (`RUN-A015`). A module that only the changed definition admits joins once Capability Authority has allowed every present member again, evaluated after the change; a member that it denies stops (`RUN-A014`), and without a decision for one of them the module's start is `NOT_READY`. An authorization evaluated before a change starts nothing in that group (`RUN-A007`). `runtimeHostGroupStatus` tells whether the live host needs a new one for the current definition (`needsNewHost`).
- **Release, pending force, and state transfer.** Releasing one member leaves peers running (`LDR-A016`). Forced release of one member while a peer is live records a pending force release (`LDR-A017`) and retries once peers finish (`RUN-A013`); once every live member has a pending force request (or an enforcement cleanup deadline expires), the group's Module Host terminates (`LDR-A018`, `RUN-A012`). Bystander peers end in `error` with `host-terminated` and retained intent/origin (`[AMEND RUNTIME §9.3.19]`), whereas a member ending alone while its group host stays alive ends with `other`. State transfer from any instance that ever belonged to a group requires every group Module Host it belonged to to have ended, verified across unclean restarts via `grp-<uuid>.lock` (`RUN-A008`, `G1303`).

## Module configuration

A module that takes configuration declares it (CONFIG; DECISIONS I87): in `configuration`, a schema
binding (`document`, a supporting CDDL schema of at most 1 MiB; `root`, a type it declares; the
`schema_commitment` of both; and `live_reconfiguration`, present and `true` only for a module that
can apply a new value while it runs) and, optionally, a package `default_value`.

- **Acceptance at `create`.** The schema is accepted on its own against the pinned common schema
  (nothing is fetched or read), its root must be a type it declares, and both roots of the declared
  commitment are computed again and must match. The default and the provisioned value must each be a
  complete value of the root. Any failure is `LOGOS_ERR_INVALID_PARAMS` naming the module instance
  or declaration (RUN-0741). Generate the declaration with `lcn-gen` from the module's
  configuration schema rather than by hand: the commitment is data computed from the text.
- **The first value.** A new instance starts at state revision 1 with the provisioned value staged
  (`protected-provisioning`), else the default staged (`package-default`; app-config v1 accepts
  package defaults), else at revision 0 with nothing: such a module cannot start until a value is
  staged through Runtime Control `update_configuration`. Its first start promotes the staged value to
  current.
- **Starting without a value.** `start_module`, `recover_module`, and the bootstrap start of the
  orchestration instance, need an eligible value. Without one the start is `LOGOS_ERR_NOT_READY`, the
  instance reports `configuration-missing` (`unloaded`, or `error` whose cause it replaces; RUNTIME
  l.3611-3613), the intent stays `requested`, nothing runs, and a later update does not start the
  module. The reference orchestration module probes it and resumes it once a value is eligible (RUNTIME
  l.3665; DECISIONS G162, settled); a host without it starts it again. For the orchestration instance,
  `start` returns `LOGOS_ERR_MODULE` at once: a startup failure other than one before `ready`
  (RUNTIME l.3955).
- **Replacing the provisioned value.** On each `start` with a `store_dir`, a provisioned value whose
  value root differs from the last one accepted for that instance is staged again as
  `protected-provisioning`; an equal one is not. Removing `provisioned_configuration` leaves the last
  accepted root as it is, so adding the same value back later stages nothing. To force a value back,
  stage it through Runtime Control. A staged value takes effect at the module's next start or live
  apply. Provisioning is per instance and is not turned off by anything else in this format
  (DECISIONS G141).
- **Updating it while the Runtime runs.** `runtimeUpdateProvisionedConfiguration` (`host.nim`; no
  Runtime Control path) stages one complete value for an instance this configuration declares, as a
  `start` with that value would (CONFIG §4). The running module keeps its current value; its next start
  uses the new one, also the orchestrator's recovery after a failure, and makes it current. Write the
  same value into this configuration first, or the next `start` stages the older one again.
  `runtimeUpdateOrchestration`, which also tells the running orchestration module, records its value the
  same way: staged until that module's next start.
- **A changed declaration.** The binding is fixed for an instance's life (CONFIG §7): a retained
  instance whose configured declaration differs from its stored one, live flag included, makes
  `start` return `LOGOS_ERR_INVALID_PARAMS` naming it, before anything runs. Give the module a new
  instance id.
- **Applying a staged value live.** For a module whose binding declares `live_reconfiguration`,
  Runtime Control `apply_configuration` hands the staged value to the running module's
  `_MODULE_apply_configuration` while it stays `ready`. The call returns once the module has answered:
  on success the value is current; a refusal changes nothing and the call succeeds with the
  `configuration-rejected` error arm (logosctl exits 4 naming it). If the module
  gives no valid answer within `apply_deadline_ms` (above; 120 s by default), its configuration is
  unknown: the call returns `LOGOS_ERR_MODULE` and the instance enters `error` with
  `configuration-indeterminate`, and is released once the module's hook returns. Start it again to
  continue; the staged value is still there. A stop or shutdown during an application waits for the
  module's answer; if the deadline passes during a stop, the instance stays `stopping`, only the caller
  gets `LOGOS_ERR_MODULE`, and the stop goes on (CONFIG l.328-329). One application runs per instance
  at a time.
- **Size.** A state whose maximal `get_configuration` response would not fit a 16 MiB frame is refused
  and nothing changes: two values near 8 MiB cannot both be kept. Through Runtime Control it is
  `LOGOS_ERR_INVALID_PARAMS` without detail (CONFIG l.198); a provisioned value at creation or at a
  host start is `LOGOS_ERR_MODULE` (DECISIONS G233). The state revision never wraps; one step is kept
  free while a start's or an application's promotion is pending (RUNTIME l.1812; DECISIONS G234).
- **Persistence.** Each configurable instance's binding and state are kept in their own record in
  `store_dir` (below), written before any change is visible. A configuration write that fails is
  `LOGOS_ERR_MODULE` and changes nothing; at a start, the attempt fails with `other`.
- **What a value must not hold.** Configuration is not a channel for authority or secrets
  (CONFIG §1): no requested permissions, grants, authority state, credentials or protected trust
  input. The Runtime checks a value's shape, never its meaning, so this rule is the module author's
  and the deployer's. Credentials and keys a module needs live in its state directory (DECISIONS
  D21); authority comes from the `capability-authority` policy.
- **Package defaults and reset.** This format accepts package defaults: a declaration's
  `default_value` is staged for a new instance that has no provisioned value. No Runtime Control
  method returns the default. An application that offers a reset takes the default from the same
  declaration the host configured (the package's own), checks that its `schema_commitment` is the one
  `get_configuration_schema` reports for the instance, and stages it with `update_configuration`; the
  Runtime validates it as a complete value under the accepted schema before it changes anything, and
  the value takes effect at the next start or live apply.
- **Keeping a configuration across an upgrade.** The binding is fixed for an instance, so an upgrade
  that keeps the configuration is a new instance id (CONFIG §7). The workflow is: read the old
  instance's value with Runtime Control `get_configuration`; turn it into a complete value under the
  new instance's schema outside Core (Core never transforms a value); then either provision it for
  the new instance (`provisioned_configuration`) or stage it with `update_configuration` before the
  new instance's first start. Retire the old instance afterwards. To keep its module state too, give
  the new instance a `state_transfers` entry, which retires the old one ("State transfer to a
  replacement instance", below).
  - **With the Runtime stopped** the store gives the old value, before the start that retires the old
    instance: logosd's `logosctl state show`
    ([DAEMON.md](https://github.com/logos-co/logosd-nim/blob/master/docs/DAEMON.md) §11; DECISIONS I245).
    It says which value the next start uses, who set it, and whether the start would put the provided
    value over it. It gives the instance's permission settings and provider id too: all of them end
    with the instance.
  - **Two acts, each with an authorization of its own** (CONFIG l.268). Reading the old instance: the
    policy decides on `get_configuration`; offline, who may read the store's files may read it.
    Configuring the new one: the host's own configuration, or `update_configuration` under the policy.
    The one never allows the other.

## What the host can expect

- **Runtime identity.** Without `store_dir`, each `logos_runtime_start` gives the Runtime a fresh
  lowercase UUIDv4 as its `runtime_instance_id`. With `store_dir`, the identity is
  `runtime_instance_id` if given, or a UUIDv4 generated when the store is created, kept with the
  store. The Runtime generates the id only because this protected configuration permits it, and
  choosing this format, or a store without `runtime_instance_id`, is the host's acceptance (RUNTIME
  l.2587; DECISIONS G192, settled). The Host Embedding API discloses no generated id (l.2588).
- **What `start` waits for.** `start` returns once the Module Loader is bound and then the
  orchestration instance is `ready` (RUNTIME l.3838; "The Module Loader"). Other modules need not be
  ready (RUNTIME l.3837), and their later failures do not affect it. `start` decides its
  result once (l.3940) and only from what happens in this start, never from a failure a store kept:
  - `LOGOS_ERR_CANCELLED` if a Runtime Control `shutdown_runtime` was accepted first (RUN-0759);
  - `LOGOS_ERR_TIMEOUT` if the orchestration instance's startup deadline, or the Module Loader's,
    passed (l.3939, l.3955);
  - `LOGOS_ERR_NOT_AUTHORISED` if starting the orchestration instance is denied, its evaluation
    fails, or its permission settings refuse it (l.3955);
  - `LOGOS_ERR_NOT_READY` if its start is refused at once without a failure being recorded: a held
    restart lock, permission settings still being reconciled, or a prerequisite in the ordering
    that is not ready while the instance is `error` (l.3955);
  - `LOGOS_ERR_MODULE` for any other failure, a missing configuration value or a static binding
    mismatch included, with the failure classification in the message (l.3939, l.3955).

  A failed `start` stops and destroys nothing: request shutdown, wait for it, then destroy (RUNTIME
  l.3942, l.3945).
- **The host cannot interrupt `start`.** Only `request_shutdown` and `wait_for_shutdown` may overlap
  on one handle (RUNTIME l.3949), so a host serializes `start` against both. What bounds `start` is
  the Module Loader's startup deadline, then the orchestration instance's. (A `request_shutdown` that overlaps anyway is accepted and `start` returns
  `LOGOS_ERR_CANCELLED`.)
- **Startup defaults belong to the orchestration module.** It applies them only while an instance's
  intent is `uninitialized`, by a conditional `start_module` carrying the `expected_execution_revision`
  that `get_readiness` reports (RUNTIME l.185). It should do so after its `_MODULE_init` returns:
  starting other modules from inside its own init spends its startup deadline on each of them, so one
  slow module could fail `start`. The orchestration instance's own intent is `requested` once the
  bootstrap starts it (DECISIONS G191, interim).
- **Shutdown.** `logos_runtime_request_shutdown` accepts and returns; `logos_runtime_wait_for_shutdown`
  returns `LOGOS_OK`, or `LOGOS_ERR_MODULE` when some realization's cleanup was unresolved or failed
  (DECISIONS G60). Execution intent is kept (RUNTIME §10.2). `shutdown_grace_ms` alone bounds the
  releases; a stop deadline applies only to a stop accepted before the shutdown and to an
  enforcement stop during it (`stop_deadlines`; DECISIONS G561). With `lcn_orchestrator`, a host that wants modules
  prepared calls `prepareForShutdown` before its request, and requests the shutdown whatever it
  answers; that phase is bounded by `prepare_grace_ms`, outside the grace ("The reference
  orchestration module", Preparations).
- **Static bindings.** `logos_runtime_register_binding` copies the table, so its memory is the host's
  again when the call returns; the code at those addresses must stay loaded, with the signatures
  INTERFACE requires, until `logos_runtime_destroy` succeeds (RUNTIME l.3908, l.3919-3923).
  Registration is closed by the first `start`, even one that fails, and by a shutdown request. A
  binding that no module names is kept, unused, until `destroy`. A new configured instance and every
  declaration must name a registered binding, or `start` returns `LOGOS_ERR_INVALID_PARAMS` before
  anything runs; a retained instance whose binding is gone starts up mismatched ("Instances and the
  configuration", below).
- **Calls on one handle.** The host serializes every call on a handle except `request_shutdown` and
  `wait_for_shutdown`, and never overlaps `destroy` with another call (RUNTIME l.3848, l.3949).
  `wait_for_shutdown` from a module callback or a Runtime thread returns `LOGOS_ERR_NOT_READY`
  instead of blocking (RUNTIME l.3950 forbids it; the check is ours).
- **Destruction.** `destroy` succeeds before the first `start`, or once shutdown completed and no
  module code is still running on a Runtime thread; otherwise it returns `LOGOS_ERR_NOT_READY` and
  the handle stays valid, so the host retries. After a `start` that failed, shutdown is requested
  and waited for first.
- **Signals** (DECISIONS G340). Loading `liblogos_runtime` leaves every signal disposition of the host
  as it was. The library is built with `-d:noSignalHandler`, so its Nim runtime installs no handler
  for SIGINT, SIGSEGV, SIGABRT, SIGFPE, SIGILL, SIGBUS or SIGPIPE; a crash inside it is the host's to
  report. The transport code (chronos 4.4.1, `asyncengine.globalInit`) sets `SIGPIPE` to ignored in its
  module initializer; the library records the disposition before that and puts it back at the end of
  its load-time constructor. The Runtime's own socket writes never raise `SIGPIPE` (`MSG_NOSIGNAL`,
  `SO_NOSIGPIPE`), so it does not need the signal ignored. logosd and the Module Host are programs and
  set their own dispositions (`daemon/docs/DAEMON.md` §13; below).
- **Threads.** With a `local-transport` rule, or with `runtime.module_host` set, the Runtime starts
  one more thread at `start`, the transport I/O thread, and stops it at `destroy`. Without either, no
  such thread exists.
- **Remote listeners and provider exports** (DECISIONS G298, K19's interim). This Runtime has no
  remote transport, so no listener, export or enrollment exists. Each of the four methods is
  authorized first (`LOGOS_ERR_NOT_AUTHORISED` when the decision denies); then
  `list_remote_listeners` and `list_provider_exports` answer an empty page (a cursor is
  `LOGOS_ERR_INVALID_PARAMS`, none having been issued), `set_provider_export` is
  `LOGOS_ERR_INVALID_PARAMS` (it names no listener record), and `set_remote_listener` that enables a
  listener is `LOGOS_ERR_MODULE`, "remote transport is not supported by this Runtime". One that
  disables a listener assigns the state every listener has by default (RUNTIME l.2769): it succeeds
  with the requested record. This Runtime keeps a listener record only for a state other than the
  default, so the lists stay empty, an export naming that listener still finds no record, and no
  `inventory_changed` hint is sent.
- **Remote-module facades and continuations** (`remote.facades`, `remote.facade_freshness_ms`,
  `remote.max_continuation_hops`; DECISIONS G355, G356, G697, G698; `docs/REMOTE.md`). Each `remote.facades`
  entry configures one local facade provider record (`provider`, `module`, `primary_contract`, optional
  `implements`/`extends`, `target`, optional `started`) with strictly no local realization fields (`RUN-0286`).
  Provider ids must be unique, must not start with `logos_` or match a Runtime-assigned name form, and must not
  collide with any local instance or provider id. `target.runtime_instance_id` must be a canonical lowercase
  `target.runtime_instance_id` must be a canonical lowercase UUIDv4 distinct from this Runtime's id;
  `started: true` requires either `runtime.remote_program` or `remote.in_process` and a `tls-tcp` target
  address. `facade_freshness_ms` bounds reflected-state validity (100 ms–3,600,000 ms, default
  30,000 ms); `max_continuation_hops` bounds transparent continuation resolution (1–16, default 4).
- **Open Admission limits** (`remote.open_admission`; RUNTIME §9.3.9.1, §9.3.9.2; TRANSPORT §8.6;
  DECISIONS G1355 to G1361, G1370 and G1488 to G1490, [IMPL]). What consumers without an enrollment may use of this Runtime, all of
  them together unless the table says otherwise. An absent field keeps its default; a value outside its
  range refuses the configuration, naming the range. Enrolled Runtimes and local modules have limits of their own, which
  none of this counts toward. The two `max_outgoing_` fields are for the other direction: what this
  Runtime's own modules open to Runtimes that admit them without an enrollment.

  | Field | Default | Range | At the limit |
  |---|---|---|---|
  | `max_evaluations` | 64 | 1–256 | admissions being evaluated at once, new ones and live ones that are decided again ahead of their end; one more Hello is refused `NOT_AUTHORISED`, and a live admission waits |
  | `max_evaluations_per_listener` | 16 | 1–256 | the same, for one listener |
  | `evaluations_per_second` | 256 | 1–100,000 | admissions evaluated within any second, new and live ones; one more Hello is refused `NOT_AUTHORISED`, and a live admission waits |
  | `evaluations_per_second_per_listener` | 64 | 1–100,000 | the same, for one listener |
  | `max_associations` | 1,024 | 1–65,536 | live admissions; one more Hello is refused `NOT_AUTHORISED` |
  | `max_associations_per_listener` | 256 | 1–65,536 | the same, for one listener |
  | `max_routes_per_admission` | 16 | 1–1,024 | live routes of one admission; one more `establish_route` is `MODULE_ERROR` |
  | `kept_per_admission` | 64 | 1–4,096 | kept for one admission while it lives: so many replay answers, and as many ended route records; the oldest goes first, and a `request_key` whose answer went is evaluated afresh |
  | `kept_total` | 4,096 | 1–65,536 | the same for all admissions together; past it the admission that has the most loses its oldest |
  | `ended_routes_kept` | 4,096 | 16–8,192 | ended route records of all admissions that ended, together, kept for observation (`list_routes`); the oldest goes first |
  | `idle_ms` | 300,000 | 10,000–86,400,000 | an admission with no Runtime Control request and no traffic on a session for so long ends: its routes as `failed` with `route-timeout`, then the admission, and its connections are closed |
  | `diagnostic_lines` | 16 | 1–1,024 | things these consumers cause in one interval that are diagnostics of their own; what follows in it is counted |
  | `diagnostic_interval_ms` | 60,000 | 1,000–3,600,000 | such an interval, from the first thing that happens in it; one diagnostic for all that was counted |
  | `diagnostics_kept` | 256 | 16–4,096 | their diagnostics kept for observation, apart from the 4,096 of everything else; the oldest goes first. As many of the Runtime's answers to them are kept for its embedder, apart as well |
  | `hint_interval_ms` | 1,000 | 100–60,000 | an `inventory_changed` subscription gets one hint for what these consumers did to one list in so long, and the authority is asked at most once for it (DECISIONS G1370) |
  | `pending_request_bytes` | 65,536 | 1,024–16,777,216 | the Runtime Control requests of one admission that wait or run, each counted with 1 KiB of its own; past it nothing more is read from its connection until enough of them have ended |
  | `max_reevaluations` | 16 | 1–256 | live admissions, and routes of theirs, evaluated again at once after a policy change; the other admissions wait their turn, blocked, and end at their deadline all the same. A route of one that had its turn does not wait for its own: it is evaluated when it is used, within `evaluation_workers` |
  | `control_workers` | 4 | 1–7 | of the 8 threads that serve all remote Runtime Control, those that may be busy for these consumers; what else they ask for waits, and enrolled Runtimes have the other threads |
  | `evaluation_workers` | 2 | 1–3 | of the 4 threads that ask the Capability Authority, those that may be busy for these consumers; up to 256 further evaluations wait apart from everyone else's, and one more fails as an evaluation without an answer does |
  | `max_outgoing_associations` | 256 | 1–65,536 | associations this Runtime opens to others for its own modules (`connect_remote` over Open Admission), live or being opened; one more `connect_remote` is `MODULE_ERROR` and contacts nobody. Several bindings to one target and export share one |
  | `max_outgoing_per_consumer` | 64 | 1–65,536 | the same, for one module |

  When an admission ends, its replay answers and its cached decisions go with it. Its audit records stay,
  and so do the records of its routes, so that an observer can still read in `list_routes` how each one
  ended and why (RUNTIME §9.3.14): the newest `ended_routes_kept` of all admissions that ended. They push
  out only one another, never the record of an enrolled Runtime, a local module or a live admission.
  Its top is low because `list_routes` pages through one copy of the records it shows, of at most 8 MiB
  (RUNTIME l.3544-3552), and is `MODULE_ERROR` when they do not fit: about 11,000 records, fewer when their
  scopes list many methods, and live routes count as well. A route holds one unused ticket at a time:
  `renew_route` ends the one before, which the replaced decision had made useless.

  Nobody withdrew the authority of an admission that ends because it was idle, so its routes end `failed`
  with `route-timeout` (RUNTIME l.3229) and their sessions with `NOT_READY`: whoever was only quiet may
  connect again. The diagnostic of the end says how long it was idle.

  `idle_ms` ends the cheapest way to hold a place among the live admissions, a connection that only stays
  open. It does not end the others: a caller that sends one request before each `idle_ms` keeps its place
  for as long as the Capability Authority goes on admitting it. There is no limit for each source address:
  callers behind one address translator would share it, and a caller with many addresses would not notice it.

  **Live admissions are decided again** (CA l.1026; DECISIONS G1489, G1490). The Runtime asks the Capability
  Authority for the next decision on each live admission before the one in force ends, also on one that nothing
  uses: twice `evaluation_deadline_ms` ahead, but a fifth of the decision's validity at most. While that decision
  lasts, nothing waits. When none follows in time, the admission ends with all its routes
  (`authority-expired`), and the consumer has to connect again. What to set up for it:

  - **The rate.** These evaluations count in `evaluations_per_second` and `max_evaluations`, and go before new
    Hellos. They need about 1.25 times the live admissions, divided by the validity in seconds, in each second.
    With `max_associations` at 1,024 and `decision_validity_ms` at 300,000, that is about 4 in a second. When it is
    more than the limits, the limits win and admissions end. The evaluations after a policy change have
    `max_reevaluations`, and count in neither of the two.
  - **The validity.** Below ten times `evaluation_deadline_ms` (50 s by default) the first question has less than
    a whole deadline to be answered in. The Runtime says so once in its diagnostics.
  - **The audit log.** Each of these evaluations is a record of the authority's: at the same rate, and for as long as
    the admissions live. With the numbers above, the default 16,384 of `audit.admission_records` hold about an hour.
  - **A slow authority or audit store.** One that stalls for longer than the time ahead ends the admissions that
    are due meanwhile. When records can no longer be stored, the authority gives no more decisions once a write has
    failed. Those given before that still count (G376), and an admission lasts for one validity at most after the last
    of them. With an authority that has little to do, that is up to almost two validities after the fault; a busy
    one writes later, so it can be longer.

  Whoever reaches such a listener can cause diagnostics at will: failed handshakes, refused Hellos,
  admissions and their ends, failed route requests, provider connections refused, opened and ended. The
  first `diagnostic_lines` of them in each `diagnostic_interval_ms` are lines of their own, with
  everything known. What follows is counted and becomes one line when the interval ends: how many of each
  kind, and how many for each cause, so that a refusal, an end, a denial and an exhausted limit stay
  apart (RUNTIME l.3427-3440). A count names no admission and no route; `list_routes` names the ended
  routes with their causes, and the authority's audit records its decisions. They are counted and kept
  apart from all other diagnostics and drop none of them. The records these consumers cause in the
  authority's audit log and among the call records are kept apart as well (`audit.admission_records` in
  docs/AUTHORITY-POLICY.md; `call_audit.admission_call_records`).

  What these consumers do also reaches the modules and Runtimes that watch this one. A subscriber to
  `inventory_changed` gets one hint for all routes they opened and closed within `hint_interval_ms`, the
  last change included; a change that is not theirs is told at once. While the authority denies the
  subscriber the list method, it is asked again only after something changed that its answer depends on.
  While the authority fails, it is asked again after `hint_interval_ms`, and the wait doubles up to 256
  times that: about four minutes at the default (DECISIONS G1370). A `route_state_changed` event cannot be
  joined with another: a subscriber whose rule covers these consumers' routes gets one for each of them
  that ends, and loses its subscription when 256 of them wait for it
  ("Runtime Control subscriptions", below). Who only wants to know that the list changed subscribes to
  `inventory_changed`.
- **Remote timeouts** (`remote.facade_refresh_timeout_ms`, `remote.handshake_timeout_ms`,
  `remote.open_timeout_ms`, `remote.process_start_timeout_ms`; DECISIONS G1200, G797, G61; [IMPL]). An
  absent field keeps its default; a value outside its range refuses the configuration, naming the range.
  None of them is needed for a deployment: a slow host, a sanitized build or a test sets them.
  - `facade_refresh_timeout_ms` (default 5,000 ms; 500–600,000 ms): the most each call of a facade's
    refresh waits. Each call's bound is `min(max(facade_freshness_ms, 500), facade_refresh_timeout_ms)`
    (G797), so a short freshness still shortens it.
  - `handshake_timeout_ms` (default 10,000 ms; 1,000–120,000 ms): each remote TLS handshake's deadline, on
    the dialing and the listening side. A dial waits for it three times, one after the other: for the TCP
    connect, for the handshake and for the Hello's answer. The top stays low because anyone who reaches a
    listener can hold one of its 64 handshake slots this long without credentials. A listener waits as
    long again for the connection's whole first frame, then closes it (G1343).
  - `open_timeout_ms` (default 15,000 ms; 1,000–600,000 ms): the wait for a target's `open_rc` or
    `open_session`. A dial and its three handshake waits happen inside it, so a `handshake_timeout_ms`
    above it does nothing for a dial; raise both.
  - `process_start_timeout_ms` (default 10,000 ms; 1,000–600,000 ms): from a remote listener or target
    process's spawn to its `listening` or `target_ready`. It has no effect with `remote.in_process`, which
    starts no process. It comes before `open_timeout_ms`, not inside it, so a `connect_remote` that has to
    start the target process can take both. `runtime_start` waits up to it for each enabled listener and
    each started facade, one after the other. A consumer's stop does not end that wait (it ends a dial,
    G575): with this above `stop_deadline_ms`, a target process that never gets ready can hold the
    consumer's stop past its deadline, to `cleanup-timeout`.

  Two bounds of a target process stay fixed: the local leg's connect and first frame (10 s,
  `remote/leg.nim` `LegConnectMs`) and an opened session nobody connected to (60 s, `PendingLegTtlMs`).
- **A remote peer that no longer answers** (`remote.keep_alive_idle_ms`, `remote.keep_alive_interval_ms`,
  `remote.keep_alive_probes`, `remote.unacknowledged_ms`; DECISIONS G1353; [IMPL]). They set this
  Runtime's end of its Open Admission connections, as a provider and as a consumer; the peer's Runtime has
  its own. An absent field keeps its default; a value outside its range refuses the configuration, naming
  the range. The systems count these times in whole seconds, so they are rounded up.
  - `keep_alive_idle_ms` (default 15,000 ms; 1,000–600,000 ms): how long a connection is silent before the
    first TCP keep-alive probe.
  - `keep_alive_interval_ms` (default 5,000 ms; 1,000–600,000 ms) and `keep_alive_probes` (default 3; 1–20):
    the time between probes, and how many without an answer end the connection. With the defaults a silent
    peer is found after 30 s. Shorter times cost a phone battery: it answers, or sends, each probe.
  - `unacknowledged_ms` (default 30,000 ms; 1,000–600,000 ms): on the Runtime Control connection, how long
    data sent may wait for the peer's system to acknowledge it. On Linux it also takes the place of
    `keep_alive_probes` there: unanswered probes end that connection once it has been silent this long. A
    provider session has no such limit ([REMOTE.md](REMOTE.md), "Open Admission limits").
  - They limit how long the admission of a consumer that vanished is kept. Its decisions are refreshed as long as it
    lives (above, "Live admissions are decided again"), and events for its subscriptions count as use, so neither an
    end of a decision nor `idle_ms` ends it. With the defaults it is 30 s when this Runtime sends nothing on the
    Control connection meanwhile. Data that it sends there starts the time of `unacknowledged_ms`, and the probes
    wait for it. So allow for both times together, about 60 s.
- **Results.** A result's message and detail stay in the calling thread's storage until that
  thread's next call into the library, or until the thread exits (our reading where RUNTIME l.3953
  is silent); `LOGOS_OK` carries neither.
- **Core dumps** (DECISIONS G795). The library never changes the core dump settings of the process
  that loads it, nor does a module library: they are the embedding application's. The Runtime's
  buffers and every direct module are in that process, so an application that carries marked payloads
  or keys decides for itself, and can do what the Module Host does (below, "Module Hosts") before it
  calls `logos_runtime_create`. A child's hard limit is at most its parent's, so an application that
  lowers its own also decides for the Module Hosts, `runtime.allow_core_dumps` or not.
- **Test hooks** (DECISIONS D27). The library has none: `build_runtime_lib` builds it without
  `lcnTestHooks`, and none of its six functions selects a hook. A Nim host built with the define
  selects one by an in-process call ([CONFORMANCE.md](CONFORMANCE.md), "Test hooks"); that call is its
  Runtime's protected input, and a host that makes it is a non-production deployment and owes the
  designation of BCP l.404 in its documentation and its operator-facing diagnostics.

## Orchestration duties

RUNTIME l.66 defines a Runtime instance as the Runtime engine plus an orchestration module, and a
RUNTIME claim covers both (BCP l.286). RUNTIME is claimed for the engine with the reference
orchestration module, `lcn_orchestrator`, wherever a host names it (logosd does: daemon/docs/DAEMON.md §4;
"The reference orchestration module" below; DECISIONS I94, docs/CONFORMANCE.md "Claims"). A host
that names another module in `orchestration` claims jointly with that module, which carries these
duties itself; the engine does not do them for it:

- **Startup defaults** (RUNTIME l.185). Apply deployment startup defaults only while an instance's
  intent is `uninitialized`, by conditional `start_module` or `stop_module` requests carrying the
  `expected_execution_revision` that `get_readiness` reports.
- **Reconciliation** (l.3631-3633). When it becomes operational, including after a Runtime restart,
  reconcile the retained `requested` intents and schedule the recoveries active policy permits,
  preserving retained origin, retry accounting, lifecycle ordering, current authority and unresolved
  cleanup obligations. The engine resumes nothing on its own ("Persistent Runtime state",
  Resumption).
- **Restart policy** (l.3648-3652). Evaluate the active restart policy and schedule permitted
  recovery through `recover_module`. Disabling automatic restart is a valid policy; an enabled policy
  bounds retry frequency, and its retry accounting survives an orchestration restart and lost
  responses (a lost `recover_module` answer is settled by reading `get_readiness`). An explicit stop
  or a shutdown cancels pending automatic recovery; the engine refuses a recovery prepared before
  either, by the revision guard.
- **Resumption after a permission or authority stop** (l.3663-3666, l.2526-2527). When required
  permissions or authority become available again, request resumption of the retained intent through
  `recover_module`; a failed resumption is subject to the restart policy. A permission settings
  replacement stops a running instance with no failure classification: the settings' `applied`
  (`permission_settings_changed_event`) is the moment to recover it, and its recovery is decided for
  the retained origin with the new settings.
- **Failure classifications** (l.3610). Treat a classification it does not recognize as an
  unspecified failure, and never derive a restart policy from its spelling.

Stopping or failure of the orchestration module pauses automatic startup and recovery (l.3668).

## The reference orchestration module

`lcn_orchestrator` (`src/logos_core/orchestration/`; DECISIONS I94) is a consumer-only module, linked
into the host, that carries the duties above. Holding the role is the host configuration's doing: its
name confers nothing (RUNTIME l.180-183, DECISIONS G53). It calls only through the Runtime Control
binding it receives at initialization (l.175), never the Module Loader, and runs one thread of its
own per instance.

- **Registration.** The host registers the static binding `lcn_orchestrator` with
  `logos_runtime_register_binding` (in Nim: `orchestratorStaticSymbols()`), or sets
  `builtin_orchestrator` and the library registers it (above), and lists one instance:
  `{instance, module: "lcn_orchestrator", implementation: {strategy: "direct_static", binding:
  "lcn_orchestrator"}, state_assignment, configuration, provisioned_configuration}`, with
  `orchestration` naming that instance. `configuration` is the module's declaration
  (`orchestratorDeclaration()`: the schema below, with the package default as its `default_value`);
  `provisioned_configuration` is the deployment's value (`encodeSettings`), and without one the
  package default applies. The value is read only at the module's start (`_MODULE_init`); a change
  takes effect at the next start. With `ordering` in its value, give the host configuration's
  `ordering` the same pairs (DECISIONS G287).
- **Schema** (`src/logos_core/orchestration/config.cddl`):

```cddl
; lcn_orchestrator configuration (DECISIONS I94): the reference orchestration
; module's start list, lifecycle ordering and restart policy (RUNTIME l.174,
; l.185, l.705-710, l.3648-3652). A supporting schema, resolved against itself
; and the common schema only.

lcn_orchestrator.config = {
  ? authority: lcn_orchestrator.target,
  ? defaults: [* lcn_orchestrator.default],
  ? ordering: [* lcn_orchestrator.order],
  ? restart: lcn_orchestrator.restart,
  ? overrides: [* lcn_orchestrator.override],
  ? resync_ms: uint32,
}

lcn_orchestrator.instance = tstr .size (1..128)
lcn_orchestrator.module = tstr .size (1..64)

lcn_orchestrator.target = {
  module: lcn_orchestrator.module,
  instance: lcn_orchestrator.instance,
}

lcn_orchestrator.default = {
  module: lcn_orchestrator.module,
  instance: lcn_orchestrator.instance,
  ? action: "start" / "stop",
}

lcn_orchestrator.order = {
  dependent: lcn_orchestrator.instance,
  prerequisite: lcn_orchestrator.instance,
}

lcn_orchestrator.restart =
  { kind: "disabled" } /
  {
    kind: "backoff",
    initial_delay_ms: uint32,
    max_delay_ms: uint32,
    multiplier: uint32,
    ? max_attempts: uint32,
    stable_ms: uint32,
  }

lcn_orchestrator.override = {
  instance: lcn_orchestrator.instance,
  restart: lcn_orchestrator.restart,
}
```

- **Fields.** Every array is a set of distinct entries; an instance id is 1 to 128 bytes, a module name
  1 to 64.
  - `authority`: the Capability Authority instance under `capability-authority`, which the module
    starts itself under the derived rules ("Under `capability-authority`") before anything else. Not
    the module's own instance, and not the Module Loader.
  - `defaults` (at most 4096): startup defaults, `start` when `action` is absent. Applied only while
    the instance's intent is `uninitialized`, by a conditional request carrying the revision it just
    read (RUNTIME l.185, l.2156, l.2172): an operator's `stop` between the read and the request wins
    (`LOGOS_ERR_INVALID_PARAMS`, and the module reads again). A default that contradicts `authority`
    is refused. An instance not listed is never started by the module.
  - `ordering` (at most 16384 pairs): a dependent's start, by default or by recovery, is issued only
    once every prerequisite is `ready` (DECISIONS G287); no cycle, no self-pair, no duplicate.
  - `restart`: `disabled`, or `backoff` with `initial_delay_ms` (1 to 3,600,000), `max_delay_ms`
    (`initial_delay_ms` to 86,400,000), `multiplier` (1 to 16), `max_attempts` (1 to 1,000,000; absent:
    no limit) and `stable_ms` (0 to 86,400,000). An episode's first recovery comes `initial_delay_ms`
    after the failure was seen; after its *k*-th the next waits `min(initial × multiplier^(k−1),
    max)`. Absent: the package default, 1 s doubling to 60 s, 8 attempts, stable after 60 s.
  - `overrides` (at most 4096): a `restart` for one instance.
  - `resync_ms` (10 to 3,600,000; default 30,000): the full re-read (below).
  An invalid value fails the module's start with `LOGOS_ERR_MODULE`, and the diagnostic says which
  field.
- **What it decides from.** Each instance's lifecycle state and intent, read with `list_modules` and
  `get_readiness`. From a failure classification it reads only whether it is one of six that make an
  `error` a resumption, not a live failure (RUNTIME l.3632, l.3663-3666; DECISIONS G291 as amended):
  `cleanup-timeout` (an enforcement stop overran its deadline, in a record an earlier build stored: an
  overrun now stays `stopping` and completes `unloaded`, RUNTIME l.575-576),
  `permission-enforcement-failed`, `authority-denied` and `authority-evaluation-failed` (a start or
  recovery the permission settings refused or the authority denied), `configuration-missing` and
  `static-binding-mismatch` (a start or recovery refused for want of configuration or for a static
  binding mismatch, which replaces an `error` instance's cause; RUNTIME l.3611-3613). The engine sets
  the last five only for such refusals and denials, settings that failed, and stops for authority,
  never for a failure of an accepted attempt. A static binding mismatch cannot end within a run, so its
  probes are refused, changing nothing, until the next `start`. Every other classification, known or not, is a live failure, and no
  restart policy is derived from its spelling (RUNTIME l.3610). Its own instance and the Module
  Loader are always left out; every other instance with `requested` intent is the module's, whoever
  its origin is, and keeps that origin (l.3631).
- **Events are hints.** It subscribes to the module-state, execution-state, inventory,
  configuration-state and permission-settings events and re-reads what they name before it decides
  (l.3285). Every
  `resync_ms` it subscribes anew, drops the subscriptions made the time before and re-reads every
  instance (l.3286; DECISIONS G225), so a lost event delays a decision by at most that long. It
  keeps each generation of subscriptions for one more interval, because dropping a subscription
  discards the events still queued for it (DECISIONS I94). A full ring of hints, or an inventory
  event, makes it re-read everything at once, without subscribing anew.
- **Recovery and its accounting** (l.3648-3652). A failure seen while the module runs (`error` with
  `requested` intent) starts an episode: recoveries on the backoff, each charged, up to
  `max_attempts`, then the diagnostic "restart attempts exhausted after *n* of *m*" and no more. The
  episode closes once the instance has been `ready` for `stable_ms`, or when its intent changes (a
  stop, a new start). A refused recovery is not an attempt (the next is still spaced); a recovery whose
  answer never arrived is one, counted once, and the module reads before it decides again. Under
  `disabled` a failure is never recovered, and the diagnostic says so once.
- **Resumption is not a retry** (l.3632; DECISIONS G289, amending G193). The module's first decision
  on an instance after it starts resumes it once, uncharged, when it finds it `unloaded`, or `error`
  with no open episode: after a Runtime restart, clean or not, or after a failure while the
  orchestration module was down. An episode still open continues charged, across any restart. Under
  `disabled` every `requested` instance in `error`, the authority included, is resumed once after the
  module starts, and not again.
- **Probes** (l.3663-3666; DECISIONS G288). An instance with `requested` intent that is `unloaded`
  (its start was refused for authority or by its permission settings, a settings replacement stopped
  it, a configuration is missing, or a prerequisite was not ready) or `error` with one of the six
  classifications above (an enforcement stop that overran its deadline, then perhaps a probe refused
  or denied, G291), and a start or stop default that was refused, is retried by uncharged probes on the policy's spacing (`delay(n)` after the last probe;
  the package default's under `disabled`), never exhausted. The authority's return to `ready`, and a
  `configuration_state_changed` or `permission_settings_changed` event for the instance, bring the
  next probe forward, never closer than `initial_delay_ms` after the last.
- **When permissions become available** (l.3665-3666; DECISIONS G288, G284). The module never learns
  the moment from the permission profile or the authority; the settings event is its hint. An instance
  a settings replacement stopped is recovered once its settings settle `applied`; one whose start or
  recovery the settings refused (`LOGOS_ERR_NOT_AUTHORISED`, `authority-denied`: they lack
  host-ambient) is recovered once a replacement gives it back, a startup default that was refused
  included, since the refused start already made its intent `requested`. Each probe is decided for the
  instance's retained origin with its current settings, so a probe made while they still lack what it
  needs is refused again and costs nothing. When a reconciliation stop overruns its deadline the
  settings are `failed` and the instance `error`: its probes are refused
  (`permission-enforcement-failed`) until, once the late cleanup has ended, an accepted replacement
  applies, and then it is resumed, under `disabled` too. A refused probe is not a failed resumption. A
  resumption the Runtime accepts and that then fails is an execution failure: under `backoff` it opens
  an episode, charged; under `disabled` it is not retried (l.3666). An explicit stop ends the probes.
- **Under `capability-authority`.** With `authority` set, the module first brings the authority up
  under the derived rules (polling it from 100 ms, doubling to 5 s), then waits for the binding, which
  it infers from the first `list_modules` that succeeds (probing from 50 ms, doubling to 2 s;
  DECISIONS G290), then subscribes and reconciles. If `list_modules` is refused later, the binding was
  lost: with `recovery: true` it brings the authority back the same way, and the instances the loss
  stopped are then resumed by probes, intent and origin kept. It never routes to the authority's
  `watch_changes`.
- **The state file.** The retry accounting is `orchestrator-state.cbor` in the module's state
  directory (format `logos-core-nim.orchestrator-state.v1`, at most 1 MiB, at most 4096 open episodes),
  locked while the instance runs. Each charged recovery is written before it is made; a write that
  fails makes no call. Under any enabled policy a state directory is required: without
  `state_assignment` the start fails with `LOGOS_ERR_MODULE`. A file that cannot be read fails the
  start too, and is left as it is: the diagnostic names it; removing it starts again with no open
  episode. A file another Runtime instance wrote is discarded.
- **Preparations** (RUNTIME l.3739-3740; DECISIONS G562-G565). The module is the preparation
  service a deployment arranges: before a stop or a shutdown the host itself requests, the host asks it
  (P7, below) to call each module's preparation method, and it answers with one outcome per instance.
  The host passes the entries with a stop's or a shutdown's request (`Preparation`, in
  `orchestration/prepare.nim`); the module's configuration value holds none, so its declaration, and
  every retained store's binding of it, stays as it was (RUNTIME l.1319-1322). Nothing in a contract
  marks a preparation method, so this deployment input is the only way the module learns one. **The
  entries are protected input**: the host passes its composed deployment configuration's, never
  anything taken from a command's arguments or a caller's request. `validatePreparations` is the one
  check; a host runs it when it loads its configuration, so a bad entry shows before the first stop,
  and P7 runs it again, refusing the whole request.
  - **An entry** names exactly one of `module` and `instance`, each at most once, and never the Module
    Loader; an instance's entry wins over its module's. `method` is the bare method name (1 to 128
    bytes); `contract` is the schema root of the contract it belongs to (absent: the instance's
    primary contract); `request` is one deterministic-CBOR value of at most 65,536 bytes (absent: the
    empty map); `deadline_ms` (1 to 600,000) is the call's own deadline. `undo`, optional, names
    another method with its own `request` and `deadline_ms`: the call that restores the module when
    the stop that followed did not happen. An entry that breaks a check makes the request
    `available: false` with a line naming the check ("the preparations are invalid: …").
  - **One call.** On its own thread the module reads the instance's record (`list_modules`; not
    `ready`: `not-ready`, no call), describes its provider, projects the descriptor to the contract
    (IF l.3905), and finds the method: a method the projection lacks is `failed MODULE_ERROR`, "no such
    method"; a method whose payloads are marked is refused with its own text, "the method's payloads
    are marked, and a preparation request is deployment configuration", since a marked payload obliges
    every holder to erase its copies (IF §1.4.1). It then establishes a route of its own (one provider,
    cardinality `single`, access to that method only, a fresh `lprep-` request key), materializes it,
    calls with the entry's deadline or the time left in the request's bound, whichever is shorter, and
    closes the route when the call ends. Nothing is kept between requests.
  - **Outcomes.** `prepared` (the method answered OK); `failed`, with the code (the method failed, the
    request was invalid, the route or a grant was refused); `timed-out` (cancelled at its deadline or
    at the bound: the method may have run in part or in full); `not-ready`; `not-applicable` (no entry,
    or nothing to undo). Each is one diagnostic line: "preparation *instance* *method*: *outcome*
    [*code*] [(*note*)] in *n* ms", or "undo …". **The answer's payload is released unread**: it is
    neither kept nor logged, so what a module reports about the work it finished or cancelled is lost
    at an orchestrated stop. To see it, call the method yourself first (through `logosctl call`); the
    orchestrated call then answers at once. A wrong entry (a misspelt method, a bad request) shows only
    at the first stop.
  - **Only `prepared` means anything was done, and nothing holds what follows.** A refusal, a module
    not `ready` or any error skips that module with its line; the host stops or shuts down whatever
    the report says (RUNTIME l.3740).
  - **Before a shutdown** (`prepareForShutdown`). Every instance with an entry, **dependents first**
    through the module's `ordering` (an instance's call starts once each dependent's has an outcome;
    one with no entry passes at once), independent ones together, at most 16 at once. The phase is
    bounded by `prepare_grace_ms` (1 to 600,000; default 30,000), counted from the request and never
    extended: each call's deadline is cut to what is left of it, so **`prepare_grace_ms` must cover the
    longest chain of preparation deadlines through the ordering**, or a prerequisite late in the chain
    gets less than its own. At the bound every call still running is cancelled and is `timed-out`. The
    shutdown deadline starts only when the Runtime accepts the request (RUNTIME l.3700), so this phase
    lies outside `shutdown_grace_ms`. From the request on the module **quiesces**: it makes no
    `start_module` or `recover_module` (its timers stay armed), until `endPreparation`, its own
    destroy, or 60 s after the phase's report, so a host that dies mid-phase does not leave the node
    without recovery. A second `prepareForShutdown` during a phase joins it and gets its report.
  - **A shutdown that does not follow.** If the host's shutdown request is refused, it calls
    `endPreparation`: quiescing ends, and each instance whose outcome was `prepared` or `timed-out`
    gets the `undo` of the entry the phase used, prerequisites first, within the grace it passes.
  - **Before an explicit stop** (`prepareForStop`). One instance, bounded by its entry's
    `deadline_ms`; then the host sends `stop_module` itself, so the stop's origin stays its own. There
    is no quiescing. If that stop is refused, or its answer is lost, after a `prepared` or `timed-out`
    outcome, the host calls `undoPreparation`: the `undo` of the entry the stop's preparation used is
    called, bounded by its own `deadline_ms` (a stop that was in fact accepted makes it fail
    harmlessly, as one line). Without an `undo` the module stays prepared, and the line says so. A
    failed undo is a line, never an error of the request. Any other instance's undo is
    `not-applicable`, with no call; if the host dies between the two calls, nothing undoes the
    preparation.
  - **The module keeps a phase's entries until the phase ends**, in memory, never durably: a stop's
    until its undo, the instance's next stop preparation, a shutdown phase, or the moment the module
    sees the stop; a shutdown phase's until `endPreparation`, the next phase, or quiescing's limit.
    So `undoPreparation` and `endPreparation` take no entries.
  - **A method of an interface** that the module implements needs that interface as the entry's
    `contract`. Without it the preparation is `failed`, and its note gives the interface's root to write
    there (DECISIONS G1425).
  - **What it needs from the policy** (`preparationNeeds(entries)`), on the contract an entry names
    (else the instance's primary one): `discover`, for `describe_provider`, in a rule that names no
    providers (the request names none, CA l.293-305); and `establish_route` and `call` on that
    module's providers, for the named method and its `undo`; and, with any entry, the Runtime Control
    methods of each call's route, `describe_provider`, `establish_route` and `close_route`
    (`PreparationRcMethods`). Under `allow-all` nothing
    more is needed. A grant that is missing gives `failed NOT_AUTHORISED` for that module, its note
    naming the refused call, and the stop goes on.
- **P7, the request API** (`orchestration.nim`; DECISIONS G565). `prepareForStop(runtimeId, module,
  instance, entries)`, `prepareForShutdown(runtimeId, entries, prepareGraceMs)`,
  `undoPreparation(runtimeId, module, instance)`, `endPreparation(runtimeId, prepareGraceMs)` and
  `cancelPreparation(runtimeId)`. Each returns a `PreparationReport` (`available`,
  and the outcomes) and blocks for at most its bound plus 1 s of handoff, **on the caller's own
  clock**: a module thread that hangs is an unavailable service, and the call returns at the bound,
  every member without an outcome counted `timed-out`. The bound is the entry's `deadline_ms` for a
  stop, the kept `undo`'s for an undo, `prepareGraceMs` for a shutdown phase and for `endPreparation`. Any
  thread may call except the module's own; a Runtime thread may too, since nothing in the phase waits
  on the caller. `available: false` comes at once when no operational `lcn_orchestrator` is
  registered for `runtimeId` (none, still bringing up the authority or probing the binding, or
  stopping), or when the entries break a check; then the host stops or shuts down at once.
  `cancelPreparation` is for a second signal, after the shutdown was requested: the waiting
  `prepareForShutdown` returns at once and the phase's calls are cancelled; it never waits on the
  module's thread.
- **What it never does.** It never sequences or requests a shutdown (DECISIONS G292): logosd's signals
  use the Host API, and `shutdown_runtime` is the one defined means. At shutdown it cancels the calls
  it has in flight and calls nothing more. It calls preparation methods only when a host asks (P7). It never stops an instance except by a `stop` default, and
  has no list of excluded instances.
- **Diagnostics.** Lines start with `lcn_orchestrator:` and go where the host points them
  (`setOrchestratorDiagnostics` in Nim; with `builtin_orchestrator` and no sink set, standard error,
  G955): each recovery and its attempt, each answer, a refused or
  invalid value, a failed start's reason, exhausted attempts. Repeated conditions are written at most
  every 30 s.
- **What its instance needs from the policy** (`orchestratorNeeds`). `list_modules`,
  `get_readiness` and `recover_module` on every instance, the five events above, and `start_module`
  or `stop_module` with the module as origin for the authority and each default, with those
  instances' execution. `get_self` needs nothing (RUNTIME l.2483). Preparations need more (`preparationNeeds`, above).
- **Limits.**
  | Limit | Value |
  |---|---|
  | lifecycle calls in flight | 16, one per instance |
  | preparation calls in flight | 16 |
  | preparation entries per request | 4096 |
  | a preparation's deadline, an undo's | 1 ms to 600 s |
  | `prepare_grace_ms` | 1 ms to 600 s; default 30 s |
  | P7's handoff past its bound | 1 s |
  | quiescing after a phase's report | 60 s |
  | P7 requests at once, per Runtime | 4 |
  | hints waiting for the module's thread | 64 events of at most 1 KiB; past either, a full re-read |
  | instances per `list_modules` page | 256 |
  | open episodes | 4096; past it no new one is opened, with a diagnostic |
  | the state file | 1 MiB |
  | authority bring-up polls | 100 ms doubling to 5 s |
  | binding probes | 50 ms doubling to 2 s |
  | a repeated diagnostic | once per 30 s |

## The Module Loader

Every module instance but one is realized and released through a Module Loader that the Runtime
binds as a system service (RUNTIME l.1548-1583; DECISIONS I89). The Loader is the module
`logos_module_loader`, built into the library as a `direct_static` binding. It advertises the two
direct strategies, and `hosted_dynamic` with the `process` placement when `runtime.module_host` is set
(LOADER §4; DECISIONS G264). It never advertises `force_release`. A strategy or placement it does not
advertise is refused with `unsupported-strategy` before any artifact is read (LOADER l.377). A
direct-static build advertises `direct_static` alone (below, "Direct-static builds").

- **Built in, never configured** (BCP l.292; DECISIONS G246, G253). The Runtime's construction
  always establishes, authorizes and binds the Loader, before anything else. Its instance id, module
  name and static binding are all `logos_module_loader`, and they are reserved: a `modules` entry,
  a declaration or `orchestration` that names them makes `create` return `LOGOS_ERR_INVALID_PARAMS`, and so does
  `logos_runtime_register_binding` with that binding id. No configuration, registration or module can
  replace or configure the Loader. The policy is not asked about it: no execution decision and no
  `execute` check is made for it (CAPABILITY AUTHORITY l.339). Its permission settings are its
  construction's: with a profile selected, the profile's minimum (host-ambient), revision 1,
  `applied`, written before the Loader is first exposed; an `update_permission_settings` aimed at it
  is `LOGOS_ERR_NOT_READY` (DECISIONS G253, I93). Without a profile they are the constant form every
  instance has.
- **Established first at `start`.** `start` realizes the Loader, checks that its primary contract is
  the pinned Module Loader contract and binds it, and only then realizes the orchestration instance
  through it. A Loader that cannot be established makes `start` return `LOGOS_ERR_MODULE` "the Module
  Loader cannot start: …", after whatever it started has been released.
- **Its own startup deadline** (RUNTIME l.628; DECISIONS G61, amended 2026-11-14). The Loader's start
  has a deadline of its own: 120 s, which `startup_deadline_ms` does not change, and which this format
  has no field for.
  - It starts when `start` begins.
  - It covers the Loader's binding, its `_MODULE_init` and readiness checks through `ready`, and the
    binding checks that follow: the pinned contract, then a `list_capabilities` call that must name a
    strategy.
  - When it passes in any of these phases, the Loader's record is `error` with `startup-timeout`, and
    the Loader never becomes `ready` or bound. Nothing is destroyed while its `_MODULE_init` still runs,
    and a call already inside it returns first. Then `start` returns `LOGOS_ERR_MODULE` "the Module
    Loader cannot start: startup-timeout: the startup deadline passed".
  - Only a new Runtime tries again.
- **Its own lifecycle** (DECISIONS G246). `stop_module` of the Loader is `LOGOS_ERR_NOT_READY` while
  it owns a realization; owning none, it stops, and every later start of any instance is
  `LOGOS_ERR_NOT_READY`. `recover_module` and `retire_module` of the Loader are `LOGOS_ERR_NOT_READY`.
  Every route to it is `LOGOS_ERR_NOT_AUTHORISED`, and the Loader serves only the Runtime's own call
  (DECISIONS G251), so no module can call it.
- **Answers that are lost** (DECISIONS G252). When a `realize` or `release` call fails or its answer
  is lost, the Runtime asks the Loader's `get_status` whether the realization exists, and releases it
  or completes the stop accordingly. If that answer is lost too, the instance becomes `error`
  (`other`, "the Module Loader's answer was lost and could not be resolved") with its realization
  `unknown`; a stop of it is accepted. An answer that breaks the contract is diagnosed and taken as a
  failed call: the Loader stays `ready` (RUNTIME l.3687; DECISIONS G360).
- **Loader loss** (RUNTIME l.3675-3689; DECISIONS G249, G360). When the Loader fails (its instance
  leaves `ready` because its realization ended or failed, or an authority ending reaches it while it
  owns a realization), every instance it realized becomes `error` with the classification
  `other` and the reason "its Module Loader failed", its realization `unknown` and its routes failed;
  execution intent is kept, and a `stop_module` of such an instance is accepted (intent cancelled,
  still `error`). Nothing starts again in this Runtime: every start and recovery is
  `LOGOS_ERR_NOT_READY`. The Runtime cannot release what the failed Loader owns, so when it owned
  anything **the host must end its process**: the Runtime writes a diagnostic "termination
  required…", `logos_runtime_wait_for_shutdown` returns `LOGOS_ERR_MODULE` with a message ending "the
  Module Loader failed: the host process must end", and `logos_runtime_destroy` returns
  `LOGOS_ERR_NOT_READY` with the same text. A Loader that fails owning nothing is released, and only
  starts are refused. An in-process Nim host can learn of it at once: `runtimeSetTerminationHook(rt,
  hook, data)`, set before `start` (`LOGOS_ERR_NOT_READY` once a start was attempted;
  `LOGOS_ERR_INVALID_PARAMS` for a nil handle or hook), is called once, on a Runtime thread, with the
  instances left unresolved; it must not call into the Runtime. It has no C export (DECISIONS G304).
  logosd uses it to end its process (`daemon/docs/DAEMON.md`).
- **Shutdown** (RUNTIME l.3714-3730). Every instance the Loader realized is released before the
  Loader. A release still running when the shutdown grace ends makes shutdown complete with
  `LOGOS_ERR_MODULE`; the Loader stays, asked only to release, until that release returns, and
  `destroy` is `LOGOS_ERR_NOT_READY` until then. Keeping the Loader delays no withdrawal: each
  instance's routes and Runtime Control binding end when its stop begins.
- **The protected realization input** (G400; `protected_inputs` above). The name
  `.lcn-protected-input` is reserved in every state directory, with the temporary names
  `.lcn-protected-input.<32 hex>`. Once an attempt's state directory is established, before
  `_MODULE_init` or before its Module Host starts, the Loader writes the instance's bytes there: to a
  new temporary file (`O_EXCL`, `O_NOFOLLOW`, mode 0600; a name that exists is never opened), flushed
  and renamed onto the reserved name, with every step relative to the directory and following no link.
  Whatever is at the reserved name first is removed without following it (a symbolic link goes, its
  target stays); a directory there fails the attempt `realization-failed`, as does a write that
  fails. An attempt for an instance without protected input removes a leftover first, so a module
  never reads a file not written for its attempt. The file is removed when `_MODULE_init` returns,
  success or failure, again at release, and when the instance is retired; its directory stays. The
  bytes' digest is part of the realization request's key (LOADER l.368-370), so a changed input is a
  new request.

## Direct-static builds

[IMPL; DECISIONS G900] A library built with `lcnDirectStaticOnly` realizes `direct_static` alone. The
define's default is a constant in core's source (`src/logos_core/directstatic.nim`), on for Android and
iOS and off everywhere else, so it also holds for a project of another tree that compiles core.
`-d:lcnDirectStaticOnly` turns it on and `-d:lcnDirectStaticOnly=false` off. No other build is changed.

- **What the library does not do.** It maps no library and starts no program: no object compiled from
  core's sources calls `dlopen`, `dlsym`, `posix_spawn`, `fork` or `exec`.
- **The Module Loader** advertises `direct_static` and nothing else (LOADER l.252-255). A module
  instance of another strategy that reaches it fails its start with `loader-unsupported-strategy`.
- **`create` refuses** with `LOGOS_ERR_INVALID_PARAMS`, each message ending "is refused: this build
  realizes direct_static alone (lcnDirectStaticOnly)":
  - a `modules` entry ("module instance …: direct_dynamic …") or a declaration ("declaration …:
    hosted_dynamic …") of another strategy, a package-backed one included;
  - `runtime.module_host` and `runtime.remote_program`, whatever the path names. To use remote transport
    in a direct-static build without spawning `logos_remote`, configure `remote.in_process` (DECISIONS
    G125 (b); above under `remote`).
- **No rule for `package_manager`.** Its mark needs a `hosted_dynamic` instance (G490), and that check
  alone answers for it. Whether a phone runs a Package Manager is open (DECISIONS G105).
- `module_host_env` and `allow_core_dumps` are accepted and have no effect.
- **Local transport on the phones** [DECISIONS G904] follows the platform, not the define. iOS has no
  `logos.local.unix-stream` profile (TRANSPORT §8.2 l.1106), so `create` refuses a `local-transport`
  routing rule ("local-transport is not supported on this platform (TRANSPORT §8.2, l.1106)"), as
  above under `routing`. Android's build accepts one, but local transport on Android is not claimed:
  no phone run tests it.
- **The library for phones** [IMPL; DECISIONS G910]: `nix build .#logos-runtime-android-x86_64` and
  `.#logos-runtime-android-arm64` (`lib/liblogos_runtime.so` for API 33 and later, with the headers, on
  x86_64 Linux), and `nix run .#build-ios-runtime -- DIR` (`LogosRuntime.framework` for arm64 devices and
  for the arm64 simulator, iOS 15.0 and later, on Apple silicon with Xcode; the app that embeds it signs
  it). Each exports `logos_runtime.h`'s six functions alone. logos-sdk-common's `tools/libaudit.py`
  (its package `mobile-audit`) checks that and what the phone's loader asks of a library; it takes
  any module's library with that library's export list.

## Module Hosts

With `runtime.module_host` set, a `hosted_dynamic` instance runs in a `logos-module-host` process
of its own, one per realization (DECISIONS G264-G267, I91; LOADER §3-§9). The Runtime starts and
ends it for the Module Loader; nothing restarts it (LOADER l.105). The packaged runtime library and
`logos-module-host` are orc builds (DECISIONS G277).

- **What the module sees.** The same entry points, initialization input and Runtime Control binding
  as in process (RUNTIME §4.2.1): every Runtime Control call, subscription and asynchronous call
  crosses to the Runtime and is answered through the instance's own binding, so values, errors,
  authority decisions and state transitions are those a direct module gets (RUNTIME l.905). The
  module's `state_dir` is the same directory. Its environment is only `module_host_env`, its
  working directory the Runtime's, and its standard output and error are the Runtime's.
- **The process.** Started with `posix_spawn`, never `fork`: standard input from `/dev/null`;
  descriptor 3 the private carrier to the Runtime (a socket pair the Runtime makes; DECISIONS G266);
  descriptor 4 a provider's listener (below); descriptor 5 the instance's restart lock (below); no
  other descriptor of the Runtime; a process group of its own; an empty signal mask, and SIGPIPE,
  SIGTERM, SIGINT and SIGHUP at their default actions. `argv` is the program's name and
  `--parent=<pid>`, the Runtime's process id, and with `runtime.allow_core_dumps` a third argument,
  `--allow-core-dumps`: nothing about the instance is in its command line or environment. The host
  first settles its core dumps (below), then binds itself to that process (DECISIONS G264, amended
  2026-11-21): on Linux it sets `PR_SET_PDEATHSIG`, so it is killed when the Runtime's supervision
  thread ends, and then, on Linux and macOS, it checks that its parent is still that pid. A host whose
  Runtime ended before that check has been adopted and exits 70; one started without a valid
  `--parent` exits 2. It runs as the Runtime's user: placement `process` is a separate address
  space, not a sandbox (LOADER §3).
- **Core dumps** (DECISIONS G795, [IMPL]; the purpose of INTERFACE l.361-362 and l.375). Unless its
  arguments hold `--allow-core-dumps` exactly, the host turns its own core dumps off before it reads
  its carrier or loads a module. On Linux it sets `RLIMIT_CORE` to 1, soft and hard, which makes the
  kernel abort a dump that `core_pattern` pipes to a program, and writes `0` to
  `/proc/self/coredump_filter`, which keeps heap, stack and static data out of any dump. On macOS it
  sets `RLIMIT_CORE` to 0, soft and hard. What cannot be set is one line on standard error, and the
  host goes on. What the module does and starts stays under that hard limit, which no unprivileged
  process can raise; the filter is the host process's own, which a module can write again. An
  inherited hard limit of 0 stays 0, and then only the filter acts on a dump that is piped.
  `logos_remote` does the same.
- **Supervision** (DECISIONS G265). One supervision thread per Runtime, started with the first host,
  watches every carrier and reaps each host it started (`waitpid` on its own pids, never on any
  child). After every end, an orderly one too, the host's whole process group is killed, and the
  end counts only once the host is reaped and the group is gone. A process the module moved out of
  the group is not covered.
- **Start and stop.** The Loader stages and verifies the artifact as for `direct_dynamic`, starts
  the host, and has it map the staged copy and run the module's checks and `_MODULE_init`; the same
  failures give the same Loader errors (LOADER l.388-403). A stop has the host call
  `_MODULE_destroy` once; the host then exits.
- **A host that ends by itself** (its module exits or crashes, it is killed from outside, or its
  carrier breaks; DECISIONS G268): the instance enters `error` with `host-terminated` and a
  diagnostic names it with the exit status, the signal or the carrier's failure; its routes fail, its
  Loader record is released, its intent is kept and nothing restarts it. A restart policy sees a live
  failure (G289). An end that follows the host's own answer (a failed `_MODULE_init`, a release) is
  classified by the Loader's answer, as for a direct module.
- **Deadlines** (DECISIONS G269). Past the startup deadline the instance enters `error` with
  `startup-timeout` and a host still in `_MODULE_init` is ended; `realization` is `unknown` until
  its end is confirmed, then `absent`. Past the stop deadline and the shutdown grace period, the
  instance stays `stopping` with `cleanup-timeout`, the host is ended, and its release completes the
  stop (`unloaded`; RUNTIME l.575-576, l.3732). Past the apply deadline
  (`configuration-indeterminate`), a hook that still has not returned one stop deadline later has
  its host ended. Past the startup and apply deadlines the state stays `error` with the deadline's
  classification.
- **Live configuration** runs `_MODULE_apply_configuration` in the host. A host that ends while it
  runs answers the `apply_configuration` caller `LOGOS_ERR_MODULE` and leaves the instance `error`
  with `host-terminated` (DECISIONS G270).
- **The Module Loader's loss** ends every host it owned; each instance's cleanup resolves when its
  host's end is confirmed, and nothing is realized again until the Runtime restarts.
- **The restart lock** (DECISIONS G275): `<work_dir>/hosts/` (made 0700) holds one lock file per
  hosted instance, named by a hash of its id. It is made with the instance (DECISIONS G1427); where
  it cannot be made, the instance is not created, and a configured one refuses the Runtime's start.
  The Runtime takes the lock before it starts a host and
  hands it to the host, so it is held while the host, or anything the module forked, runs. After
  the Runtime ended without completing shutdown, a stored hosted instance whose lock is still held
  reports `realization` `unknown`, and `start_module` and `recover_module` answer
  `LOGOS_ERR_NOT_READY` ("a Module Host of the previous run may still be running"); the Runtime
  tries the lock again every second and the instance is restored as any other (`error`,
  `host-terminated`) once it can take it. After a completed shutdown that left it `stopping`
  (DECISIONS G357) it stays `stopping`, `unknown`, until the lock is free, then completes its stop. A
  member of a host group whose start had not ended waits for each `grp-<uuid>.lock` that is held, since
  a store that an older build left may not name its host (DECISIONS G1465, G1525). A diagnostic names every file that an instance
  waits for. Nothing ever connects to a host of an earlier run. The files are not removed;
  they hold no data.
- **A hosted provider** (an instance whose record names a contract; DECISIONS G267, G273, G274):
  before its host starts, the Runtime creates its endpoint under `runtime.endpoint_dir` exactly as
  for a direct provider served over local transport, and hands the host the listening socket as
  descriptor 4. The host serves it with the Runtime's transport code before it reports the module
  initialized, and the Runtime checks the socket is still the one it made before the instance is
  `ready`; a listener that does not reach the host, or a path replaced meanwhile, fails the start and
  nothing is served. Every route to it is `local-transport` (above, `routing`). Payloads go between
  the consumer's process and the host directly; the Runtime stays on the control path. It judges
  each Hello, admits each call, subscription and delivery and keeps each session from what the host
  reports without payloads, so tickets, access, revocation and the call records' outcomes are
  exactly those of a direct provider's transported routes. The host checks each payload against the
  selected contract with the Runtime's own checks, runs the provider's code for each admitted call
  (synchronous or deferred, up to 64 at once), commits the Response and reports the commitments a
  call record retains; those roots, and what the host sends a consumer, rest on the host
  (docs/CONFORMANCE.md, DECISIONS G273, G274). The endpoint goes with the realization, as a direct
  provider's does.
- **A hosted consumer** (DECISIONS G267): its route handles and their connections are in its host,
  which connects to the provider's endpoint itself, so payloads go between the two directly. The
  host keeps a route's ticket and endpoint path from the `establish_route` or `renew_route` answer
  it passes on to the module, until the route's handle is materialized or the route ends; the
  Runtime makes every decision of `materialize_route` and of each call, subscription and end
  observer through the handle, as for a direct consumer, so codes, ends and their order are a direct
  consumer's. Every host receives the Runtime's Transport limits, which its own connections use.
- **The Package Manager and its Storage provider** stay `hosted_dynamic` (C1; DECISIONS G395): their
  `lcn.storage_fetch` reads then go between the two hosts directly, and a `direct_*` placement of either
  would put package archives into the Runtime's process (`sdk/docs/STORAGE-FETCH.md` §8).
- **Exit statuses** of the program, for a log: 0 after an orderly release; 2 when it was not started
  by a Runtime (descriptor 3 is not a connected local stream socket; on Windows a `--parent=`,
  `--parent-handle=` or `--carrier=` argument is missing or names none, or the build is not one G333
  lists); 70 when its carrier broke the protocol or closed unexpectedly.

## Runtime limits

Every limit of the engine in one place (RUNTIME l.3252-3254 and BCP l.375 ask for them to be
documented; DECISIONS I88). Only the ones marked "here" are set in
this file; the others are fixed (tests set the engine limits smaller).

| Limit | Value | Set |
|---|---|---|
| known module instances, retained ones included (`MaxInstances`) | 1024, the Module Loader instance among them; past it `create_module` is `LOGOS_ERR_MODULE` | fixed |
| the Module Loader | one instance, with one thread of its own; its calls run on the lifecycle workers | fixed |
| the persistent store's snapshot (`MaxStoreBytes`) | 64 MiB | fixed |
| lifecycle workers (`MaxWorkers`): bind, init, destroy, completion callbacks, `observe_end` handlers, apply hooks | 64, started on demand | fixed |
| overflow lifecycle workers (`MaxNestedWorkers`) | 64 more, one per `starvationDelay` (50 ms) while jobs wait behind 64 busy workers and none finishes; nothing is ever refused (DECISIONS G242) | fixed |
| call workers for asynchronous calls (`MaxCallWorkers`) | 64, started on demand | fixed |
| overflow call workers (`MaxNestedCallWorkers`) | 64 more, the same way; when calls still wait for `refuseDelay` (1 s) with all 128 busy, the oldest call that has not started completes `LOGOS_ERR_MODULE` "no call worker is available" through its callback (G242). For a refusal, a call worker is busy while it runs a job: one started but not yet running one is not. If no call worker takes or finishes a job for 10 × `refuseDelay` (10 s) while calls wait at the bound, the oldest is refused anyway, one each such period | fixed |
| call workers the Package Manager can hold at once | 58 of the 128: 16 watches, 34 operations (2 running, 32 queued) and 8 page calls (readers' handoffs among them), each holding one for its whole length; a stated limit with no lane of its own, which leaves 70 for every other module's hosted calls (DECISIONS G501). Its system-service binding uses a worker of its own (G493) | fixed |
| asynchronous calls prepared and not released (`MaxAsyncCalls`) | 4096; one more is `LOGOS_ERR_MODULE` (INTERFACE l.1998) | fixed |
| evaluation workers and queue (`EvalWorkers`, `EvalQueue`) | 4 threads, 256 waiting; for consumers without an enrollment "Open Admission limits" | fixed |
| handler passes per operation (`MaxPasses`) | 8; more is an evaluation failure | fixed |
| Runtime Control event workers (`MaxEventWorkers`) | 64 | fixed |
| observation: pages, snapshots, `observe_end` registrations | "Observation", Limits | fixed |
| Runtime Control subscriptions and their queues | "Runtime Control subscriptions", Limits | fixed |
| direct event deliveries queued for one subscription while another thread runs its handler (`eventQueue`, `eventQueueBytes`) | 1,024 deliveries or 16 MiB of event data; one more ends the subscription with `LOGOS_ERR_MODULE` (`routing`, "Events on a direct route"; DECISIONS G176) | fixed |
| ended route records kept per consumer | 4096; for a consumer without an enrollment "Open Admission limits" | fixed |
| `request_key` answers kept per consumer (`MaxRetainedKeys`) | 4096; for a consumer without an enrollment "Open Admission limits" | fixed |
| what consumers without an enrollment may use | "Open Admission limits" | here |
| committed changes and diagnostics kept for observation | 4096 each; diagnostics about consumers without an enrollment "Open Admission limits" | fixed |
| payload depth (`max_payload_depth`) | 128 to 1024, default 1024 | here |
| call records in memory (`call_audit.call_records`) | 1 to 1,000,000, default 4096 | here |
| call records of Open Admission consumers in memory (`call_audit.admission_call_records`) | 1 to 1,000,000, default 1024 | here |
| the Capability Authority's audit records (`audit.records`, `audit.admission_records`) | docs/AUTHORITY-POLICY.md | in the policy |
| deadlines | `runtime` (Fields) | here |
| transport aggregates | docs/CONFORMANCE.md, "Transport limits", on the Runtime's transport I/O thread (DECISIONS I90); the ones `transport` names are set here (next row) | fixed |
| transported routes: I/O thread limits and Event output | `transport` (Fields) and "Event output" under `routing` | here |
| the reference orchestration module | "The reference orchestration module", Limits; `resync_ms` in its value | fixed |
| Module Hosts | one process per `hosted_dynamic` realization; their Runtime Control requests run on 64 proxy workers per Runtime, started on demand; a carrier frame is at most 16 MiB + 64 KiB | fixed |
| state transfers | one entry per instance on each side; `move` is one rename and copies nothing; `copy` at most `max_bytes` (1 GiB by default, at most 2^40), 1,000,000 entries (`MaxTransferFiles`), 64 directory levels (`MaxTransferDepth`), and 64 MiB left free on `state_root`'s file system | here |

## Loaded code

The Module Loader is the ABI caller for every instance but its own: it binds, initializes and
destroys module code (LOADER §6), and the Runtime's bootstrap mechanism does so only for the Loader.
A `direct_dynamic` library, once mapped, stays mapped for the Runtime's life, and a static binding
stays registered until `logos_runtime_destroy`: bindings are never unloaded (DECISIONS I88, deviation
1; TF-03). RUNTIME l.368 requires only that a binding be kept until every context made from it has
been destroyed, and unloading code that a module's own threads or registrations may still reach
would crash the process (l.3705). The cost is one mapping per (hash suite, digest, module) for the
Runtime's life: a host that cycles many distinct artifacts through one Runtime should restart it.

## Under `capability-authority`

- **The authority is part of the library.** `liblogos_runtime` links the Capability Authority (CA
  §1, l.145) and registers its symbol table itself, as binding `logos_capability_authority`: it is a
  Logos-defined system module whose call surface uses reserved names, which a host-registered table
  cannot (DECISIONS I84). A host that registers a binding with that identifier anyway gets
  `LOGOS_ERR_INVALID_PARAMS` from `start`. The Runtime hands the instance its inputs in process
  (RUNTIME l.1597): `policy`, the Runtime identity, the attribute source and the wall clock, keyed by
  its state directory `state_root/<state_assignment>`. The authority keeps its grants, audit and
  policy revision there; the Runtime keeps its identity in `store_dir`, so both name the same Runtime
  across starts.
- **Who starts the authority.** The bootstrap starts the orchestration instance only. Until an
  authority instance is bound, the Runtime answers from rules derived from this configuration, never
  configurable (BCP l.365; RUNTIME l.1548-1566, RUN-0305, RUN-0306, RUN-0311). They name the
  orchestration instance as the only consumer and the authority instance as the only target, and allow:
  - Runtime Control `start_module`, `recover_module` and `get_readiness`;
  - `module_execution` `start` in `direct` mode, with the orchestration instance as origin.

  Nothing else is allowed before the binding. Once the authority is `ready` and passes the binding
  checks (RUNTIME l.1568-1583), every module operation is decided by it, and the derived rules lapse:
  the two never decide the same operation. The authority does not start itself: the reference
  orchestration module starts it when its value names it in `authority` ("The reference
  orchestration module").
- **Fail closed.** While no binding exists, every operation the authority would decide is refused
  with `LOGOS_ERR_NOT_AUTHORISED`, classified as an evaluation failure; nothing falls back to a less
  constrained policy (RUNTIME l.1646-1653, RUN-0050). An evaluation that takes longer than
  `evaluation_deadline_ms` is an evaluation failure too, never a deny.
- **Losing the authority.** When the bound instance stops, fails or loses its notification path, every
  execution it authorized ends (CA l.854): those modules stop, classified as an authority ending,
  with their intent kept. The orchestration and authority instances, authorized by the derived rules,
  keep running. With `recovery: true` the derived rules apply again, so the orchestration instance can
  recover the authority and then the stopped modules (RUNTIME l.1590-1596). With `recovery: false`
  (the default) only a host restart restores the deployment.
- **Authority over time.** A module's execution authorization is renewed before its decision's
  `valid_until`, on a lane of its own; one that is not renewed, or whose grant is revoked or expires,
  or that a policy change no longer allows, stops the module (CA §5.1, §8). A route is re-authorized
  when a grant or policy change affects it: a deny or a narrower allow revokes it; an evaluation
  failure leaves it `ready` but refuses its calls until a later decision allows it again. A route's
  `expires_at` is never extended (DECISIONS G170).
- **Time assurance** (RUN-0940). The host's wall clock is trusted for `valid_until`. Each validity is
  also held on a monotonic clock fixed when the decision is received, so a backward step of the wall
  clock never extends authority and a forward step ends it early. There is no skew tolerance. A remote
  peer's certificate is judged by the same host clock, read apart at each handshake, with a floor
  ([REMOTE.md](REMOTE.md), "The model").
- **Events.** A subscription is decided when it is activated and again at each delivery, and a
  publication at each delivery (DECISIONS G175). Under an authority that issues only single-use
  decisions, every delivery costs two evaluations on the publishing thread. A subscription whose
  delivery decision does not allow it (a deny, or an evaluation that fails) ends, on a direct route
  and over local transport alike; its handle reports the end with `LOGOS_ERR_NOT_AUTHORISED` through
  `observe_subscription_end`, and its `unsubscribe` returns `LOGOS_OK` once. An idle subscription
  learns that its authority ended at its next event, not when the policy changes (DECISIONS G175).
- **Grants and in-process host hooks.** A grant comes from a module that a policy `issue` rule allows, or from the embedding
  host through the authority's protected path. An in-process host reaches the authority either directly via
  `authorityFor(state_root/<state_assignment>)` (`issueProtected` and `revokeProtected`, `docs/AUTHORITY-POLICY.md`, "Grants") or through the Runtime host hooks in `logos_core/runtime/host.nim`:
  - `runtimeIssueProtectedGrant` / `runtimeRevokeProtectedGrant`: issue or revoke a protected grant on the bound Capability Authority instance.
  - `runtimeSetPackagePin` / `runtimeClearPackagePin`: register or clear a protected in-process package pin (form `(b)`) for subsequent `create_module` calls (DECISIONS G691, G693).
  - `runtimeInstanceHandoff`: read the verified retained package selection (`package`, `version`, `manifestCommitment`, `signerProfile`, `signerPublicKey`, contracts, `providerId`) of an instance.
  - `runtimeSetOnRetire`: set before `start`; invoked on the Runtime thread immediately after an instance is retired so the host can enqueue cleanup of its own on a background thread. Retirement itself revokes no grant (RUNTIME l.3453), and `logosd` sets no such callback (DECISIONS G728). The callback must return promptly and must not call back into the Runtime or the Capability Authority synchronously.

  None of these hooks has a C export (DECISIONS G304, G696).
- **The attribute source** (BCP l.373; DECISIONS G696, I179). The authority matches policy subjects against facts the
  Runtime keeps for each instance: its id, module name, and — for a package-backed instance — its accepted
  `selection.package` (`package` and `version`, immutable for the instance's life) and `selection.signer` (what
  the last Package Manager handoff of this run verified: none after a restart until the first one, refreshed on
  equal-commitment signer rotation and cleared when a handoff is refused, evicting cached decisions for the instance as
  consumer, target, or backing provider; DECISIONS G726, G727), so policy rules naming
  `packages: [...]` and `signers: [...]` match package-backed instances (`docs/AUTHORITY-POLICY.md`). Non-package
  instances carry neither `selection.package` nor `selection.signer`. A host does not supply the facts. logosd's
  deployment document states it ([DEPLOYMENT.md](https://github.com/logos-co/logosd-nim/blob/master/docs/DEPLOYMENT.md) §11).
- **What the Runtime retains about decisions** (RUNTIME l.1661-1663, RUN-0330). The last 4096
  authorization answers, in memory: for each, the consumer, operation, target, decision id, source,
  outcome and the grants it used. They are lost at exit; the authority's own audit is what persists.

## Persistent Runtime state

With `runtime.store_dir`, the Runtime keeps its own persistent state there (DECISIONS I82; RUNTIME
l.3364-3371, l.3632). Without it nothing persists: every `start` is a new Runtime with a fresh
identity, and every configured instance is new.

- **Where it is.** `store_dir` holds `runtime-state.cbor` (one deterministic-CBOR value, format
  `logos-core-nim.runtime-state.v2`, which a build older than the re-pin's P5a cannot read; a v1 store
  is read as one written by a run that did not complete shutdown), one `cfg-<hash>.cbor` side record per configurable instance
  (its configuration binding and state, up to about 17 MiB), while a permission profile is selected
  one `prm-<hash>.cbor` side record per instance (its permission settings: revision, permissions and
  status, `store.cddl`'s `lcn.prm_record`; DECISIONS I93), one `xfer-<hash>.cbor` side record per
  instance a state transfer populated (below), and `lock`. The directory is
  created with mode 0700 and refused at `start` (`LOGOS_ERR_MODULE`) if group or other may access it
  or another user owns it; the files are created 0600. Each change is written to a temporary file,
  flushed to the medium (`F_FULLFSYNC` on macOS), renamed over the old file and the directory flushed,
  so after a crash the file holds either the old state or the new one. On Windows (DECISIONS G742) the
  directory is created with its user as owner and a protected access list for that user alone, which the
  files inherit. One that exists is refused when someone other than that user, SYSTEM, Administrators or
  TrustedInstaller owns it or has any right in its access list, or may replace it through a directory above it;
  `icacls <dir> /inheritance:r /grant:r "%USERNAME%:(OI)(CI)F"` makes it private. The state is at most
  `MaxStoreBytes` (64 MiB); a change that would exceed it fails like a write.
- **One Runtime per store.** The Runtime holds an exclusive lock on `lock` from `start` until
  `destroy`. A second `start` on the same store, in this process or another, returns
  `LOGOS_ERR_MODULE` ("the state store is in use"). Taking the lock is how the Runtime knows that the
  previous process has ended, and with it every realization it ran in that process (direct mode,
  RUNTIME l.3645). Processes a module started on its own are outside this evidence.
- **Identity.** A configuration whose `runtime_instance_id` differs from the store's makes `start`
  return `LOGOS_ERR_INVALID_PARAMS`, and nothing is written. A store that is deleted, or replaced by
  another, under a host-chosen `runtime_instance_id` needs a new `runtime_instance_id`: addresses and
  revisions under the old one may already be known elsewhere (DECISIONS G192).
- **What survives a restart.** For each instance: its id, its provider id, the record it was created
  from (including its `package_pin` and retained `package_selection` — package identity, manifest commitment and accepted signer — for package-backed instances; DECISIONS G351, G692), its lifecycle state, its failure classification and reason, its execution intent, the
  intent's revision and its origin; for a configurable instance, its configuration binding, state
  revision, current and staged values and their provenance; with a profile selected, its permission
  settings, revision and status kept. Settings that were `pending` when the Runtime ended settle as
  it opens, at the same revision: `applied`, or `failed` for a permission no active point enforces
  (no realization survives the process; RUNTIME l.2518). An instance with no settings record (created
  while no profile was selected) gets revision 1 with no permission. The store must agree with the
  selection: settings saved while a profile was selected make `start` return `LOGOS_ERR_MODULE` when
  no profile is selected, or when they name a permission the selected profile does not define,
  naming the instance; accepted settings are never dropped silently (RUNTIME l.2471). Also the ids of retired instances with
  the state assignments they keep, and `create_module` keys. A configurable instance whose side
  record is missing or does not hold the binding its record names makes `start` return
  `LOGOS_ERR_MODULE` naming it, and nothing is written. Not kept: routes and their keys (a route id from an earlier run is
  unknown), realizations, authorization answers and the change log. Every execution revision after a
  restart is larger than any the Runtime exposed before (RUNTIME l.3370).
- **Instances and the configuration** (RUNTIME l.1316-1322; DECISIONS G160 as changed, G243 as changed).
  - A configured instance the store holds is the same instance while its declaration facts are
    equal: its record, leaving out the artifact's `local_path` and the permissions' `reason` texts,
    which it takes from the configuration.
  - *A static binding mismatch.* A retained `direct_static` instance is mismatched for the run when
    its facts differ from the configured ones, when its binding is not registered for its module, or
    when nothing supplies its facts (a configured instance the configuration no longer names). An
    instance `create_module` made is compared with its module's declaration, with its own state
    assignment. A mismatched instance keeps its retained record and state, is not realized, and
    `start` does not fail: an `unloaded` one with `requested` intent reports
    `static-binding-mismatch`, and `start_module` or `recover_module` on it returns
    `LOGOS_ERR_NOT_READY` with that classification, before any module code or Module Loader call. An
    instance restored as `error` keeps its classification until such a refusal replaces it. A later
    `start` with the same facts and binding makes it realizable again. Supplying the same binding
    identifier asserts implementation continuity: a build whose implementation is not compatible with
    the retained state registers it under a different binding identifier and configures a replacement
    instance (RUNTIME l.1320), which can take the old one's state through `state_transfers` (above).
  - For a `direct_dynamic` or `hosted_dynamic` instance, different facts still make `start` return
    `LOGOS_ERR_INVALID_PARAMS` naming the instance, before anything runs (DECISIONS G160, interim):
    give the changed module a new instance id, and retire the old one once it is no longer configured.
    The one exception is an instance the host lists in `artifact_adoption` whose facts differ only
    in the artifact's hash: its record takes the new hash (DECISIONS G505; above).
  - For a package-backed instance (`strategy: "package"`), its exact pin is immutable for the instance's
    life: changing the configured pin (or switching between package-backed and non-package) on an
    existing instance id makes `start` return `LOGOS_ERR_INVALID_PARAMS` (DECISIONS G92, G692); upgrade
    by configuring a replacement instance with its own id and `state_transfers`. The state of an instance
    that a module created on a pin can move while the Runtime runs ("Moving kept state while the Runtime
    runs", below). `artifact_adoption` is
    refused for package-backed instances. Before every start, restart and recovery, the Runtime requests
    a fresh authenticated Package Manager handoff (G351, G692): if the Package Manager is not ready,
    refuses the handoff, or returns a differing package, version, manifest commitment, artifact id/hash/suite
    or declaration facts, the start fails with `LOGOS_ERR_NOT_READY`, records `prerequisite-unavailable`
    with the cause in `reason`, and keeps `requested` intent (G695). Only `artifact.local_path` (adopted
    on match) and `signer` when `manifest_commitment` is equal (retaining the original accepted signer)
    may differ.
  - A package-backed instance's placement is the configured one (DECISIONS G992). Switching an existing
    instance id between `process` and `sandbox` (`process_package` and `sandbox_package`) is applied at
    `start`, before anything runs, with a diagnostic "instance … takes its configured placement … in
    place of the retained …"; the next handoff carries it. This differs from the hosted forms: the same
    switch on a `hosted_dynamic` entry is a changed fact and is refused, as above. With no permission
    profile, an instance switched to `process` runs unconfined at its next start; under a profile its
    settings decide, and a `sandbox` entry's settings hold no `host-ambient`, so the start is refused.
  - An id that was retired cannot be configured again, and a state assignment a retired instance
    keeps cannot be given to another instance (`LOGOS_ERR_INVALID_PARAMS`).
  - An instance dropped from the configuration stays known, with its state, until it is retired.
- **Resumption after a restart, and retries after a failure** (RUNTIME l.3632).
  - *Resumption.* At every `start`, the Runtime re-establishes the Module Loader instance and then
    the orchestration instance, each the same way: a retained `requested` intent whose origin is the
    host is resumed, with its revision and origin kept; otherwise (never started, explicitly
    stopped, or requested by a module) the instance is started anew with the host as origin, and a
    diagnostic says so (DECISIONS G191, interim; I89). The Runtime starts nothing else. Any other instance's retained `requested` intent is
    acted on only if the orchestration module resumes it, by `recover_module` (RUNTIME l.3631).
  - *How instances come back.* An instance that was running when the Runtime ended cleanly comes back
    `unloaded`, with its intent. One that was `loaded`, `ready` or `stopping` when the Runtime ended
    without completing shutdown (a crash, a kill) comes back `error` with the classification
    `host-terminated` (RUNTIME l.3634; DECISIONS G193). An instance that was already `error` keeps its
    classification. A completed shutdown marks its last record (DECISIONS G357): an instance it left
    `stopping` past the grace period completes its stop at the next `start` (`unloaded`, with an
    enforcement classification it kept), or, if hosted with its restart lock still held, once the lock
    is free. The next write removes the mark.
  - *Resuming is not a retry.* Bringing an instance back after a restart, clean or not, is a
    resumption: it counts as no restart attempt against any restart policy. A restart policy counts
    the `recover_module` calls made after the instance failed while the Runtime was running, and an
    episode of them still open when the Runtime ended continues, charged, after the restart
    (DECISIONS G193 as amended, G289).
  - *No policy in the Runtime.* The Runtime itself never restarts anything. The reference
    orchestration module does: "The reference orchestration module", above.
- **Persistence failures.** When the state cannot be written, nothing new starts: `start_module`,
  `recover_module`, `create_module` and `retire_module` return `LOGOS_ERR_MODULE`. Stops and failures
  still take effect at once (routes end, realizations are released), but observers keep seeing the
  last state written, and a reply that would carry the new state is `LOGOS_ERR_MODULE`. The write is
  retried every second; the first that succeeds makes everything visible. `wait_for_shutdown` returns
  `LOGOS_ERR_MODULE` if the final state could not be written. A store that cannot be read at `start`
  (corrupt, from a newer format, or failing its consistency checks) makes `start` return
  `LOGOS_ERR_MODULE`, and the file is left as it is.
- **Backup, restore and rollback.** Back up `store_dir` and `state_root` together, with the Runtime
  stopped. Restoring an older store brings back the instances, intents and keys it lists, including
  instances retired since: avoid it after retirements. Revisions stay safe after a restore while the
  system clock has not gone back: the Runtime takes its revision epoch from the clock, so restore no
  sooner than a second after the newest run started.
- **Protection at rest.** The state is not encrypted; the operating-system user is the boundary.
- **Recovery and retirement** (RUNTIME §9.3). `recover_module` starts a new attempt for an instance
  whose intent is still `requested` and that is `unloaded` or `error` with its cleanup complete,
  given the `expected_execution_revision` the caller read. It keeps the intent, its origin and the
  record, and execution is authorized for that retained origin, not for the caller (l.3405). One
  revision value admits at most one attempt: a repeated or concurrent recovery with it is
  `LOGOS_ERR_INVALID_PARAMS`, so a restart policy counts the recoveries it was answered, or reads
  `get_readiness` when an answer was lost. After an explicit stop, and during shutdown, recovery is
  `LOGOS_ERR_NOT_READY`. `retire_module` removes an instance for good once it is `unloaded` or
  `error`, its intent is not `requested`, nothing of a realization or its cleanup is left, no other
  instance's `requested` intent names it as origin, and the configuration no longer lists it
  (`LOGOS_ERR_NOT_READY` otherwise). A target on another Runtime is `LOGOS_ERR_INVALID_PARAMS`
  (DECISIONS G194, interim). The removal is written before the answer. The instance's permission
  settings go with it: they stay attributed to its address and pass to no other (RUNTIME l.2564), so a
  new instance of the same module is provisioned afresh.
- **Retention.** Retiring an instance keeps its state directory and reserves its state assignment:
  retirement is not deletion (BCP l.400). The library deletes no state directory. A host removes a
  retired instance's directory offline, with the Runtime stopped (logosd's `logosctl state purge`,
  [DAEMON.md](https://github.com/logos-co/logosd-nim/blob/master/docs/DAEMON.md) §11; DECISIONS G143), and never one a state transfer still owes (its
  replacement's directory missing: the next start of the replacement completes it, once the directory can
  be moved). The tombstone keeps the
  assignment reserved, so it is never reused. The store says that the state was purged, and when
  (DECISIONS G1524). A name in `state_root` starting with `+` is the
  Runtime's (an unfinished copy or purge) and is removed at the next start, but for `+purging-<assignment>`
  while the store does not have that purge: it was not made, and the directory gets its name back. A replacement
  instance gets a retired or replaced instance's state only through `state_transfers` (below).
- **Bounds.** At most `MaxInstances` (1024) known instances, retained ones included, for
  `create_module`.

## State transfer to a replacement instance

An instance's module state stays with its state assignment: a new instance, even of the same module,
starts with its own empty directory (RUNTIME l.3446, l.2565). To replace instance `a` by a new
instance `b` that continues from `a`'s state (an upgrade under a new id, a changed declaration),
give `b` its own `state_assignment` in `modules` and add `{from: a, to: b, mode: move}` (or
`mode: copy`) to `state_transfers`, with the Runtime stopped. The entry is the authorization (DECISIONS G306): no
Runtime Control method moves state.

At the next `start`, before the orchestration instance or anything else starts (DECISIONS I96):

1. Every entry is checked, and a refused one fails the start with nothing changed (table below).
2. For `copy`, `state_root/<a's assignment>` is copied into a staging directory
   `state_root/+transfer-<hash of b's assignment>` and flushed. The transfer records are written. Then one
   write creates every `b` (`unloaded`, intent `uninitialized`, its own assignment), with the other new
   instances of the configuration, and retires every `a` that is still known (RUNTIME l.3413: the
   deployment's stop; its intent ends with it). So all entries take effect or none (DECISIONS G1435): a
   start that is refused or cut off before it leaves every `a` as it was. Then, for each entry,
   `state_root/<a's assignment>` (`move`) or the staging directory (`copy`) is renamed to
   `state_root/<b's assignment>`, and `state_root` is flushed. A rename that fails refuses the start, and the
   next start makes it. A diagnostic says "state transfer: a (a-state) to b (b-state), move", or "…, copy,
   N bytes in K files".
3. `b` starts only the ordinary way (the orchestration module or a Runtime Control `start_module`;
   the bootstrap itself when `b` is the orchestration instance), with its own authorization,
   initialization and readiness (RUNTIME l.3418).

`a`'s id and its assignment stay reserved on its tombstone, as for any retirement. After `move` its
directory name is gone; after `copy` its directory stays as it was, for a later rollback or a purge.
An applied entry is satisfied: left in the configuration, it changes nothing at later starts, and can
be removed whenever convenient.

A `copy` skips the protected realization input's reserved name and its temporary names at the top of
the source (G400): one instance's input never reaches another's directory, and is not counted against
`max_bytes`. A `move` takes the directory as it is; the replacement's first attempt replaces or
removes the file before its initialization.

- **What `b` gets.** The files only. Its configuration comes from its own entry (CONFIG l.255-261),
  its permission settings from its own provisioning, and its grants from the policy; `a`'s
  configuration and settings records are deleted with its retirement, and its grants name `a` and
  pass to no other instance (CA l.725). No route survives a restart. Read `a`'s configuration while
  it is still known ("Keeping a configuration across an upgrade", above).
- **No snapshot for `move`.** `move` is one rename on one file system and reads nothing. Back up
  `store_dir` and `state_root` together before a start that applies an entry: the backup is the
  rollback (RUNTIME l.3414-3415, l.3419; BCP l.399).
- **`copy`.** The source's directory stays as it was, so it is the rollback: a later entry
  `{from: a, to: c, mode: copy}` gives a new `c` `a`'s state as it was at the transfer (RUNTIME
  l.3453: `a`'s tombstone keeps its assignment). What is copied:
  - directories and regular files only. Any other entry (a symbolic link, a socket, a FIFO, a
    device) refuses the transfer, naming its path. A link at the root of `a`'s directory is followed;
    inside, none is. Hard links become separate files. Each file keeps its permission bits;
    directories are made 0700; owners, times, extended attributes and ACLs are not kept;
  - at most `max_bytes` of file content (1 GiB by default), 1,000,000 entries and 64 levels of
    directories, with that many bytes and 64 MiB more free on `state_root`'s file system. All of
    it is measured, reading metadata only, before anything is written;
  - every file and directory is flushed before the commit. A large copy lengthens the start: there
    is no deadline.
- **`copy` reads the state in the Runtime's process** (in logosd, the daemon's). The Runtime
  thread reads and writes every byte of `a`'s files through one 64 KiB buffer, zeroed after the copy
  and on every error before it is freed (in orc builds; DECISIONS R5); nothing else of the content is
  kept, logged or recorded. `move` reads nothing. Apart from `copy`, no module state passes through
  the Runtime or logosd.
- **Quiescence.** The source must have nothing of a realization left (RUNTIME l.3413, l.3428): its
  realization is `absent`, and nothing it owned is pending. A direct instance of an earlier run
  qualifies once the Runtime holds the store lock, after a clean end or not. For a `hosted_dynamic`
  source the restart lock is the evidence ("Module Hosts", above): it must exist and be free. An
  instance that never accepted a start had no host, and a lock file that is missing does not
  matter then (DECISIONS G1427). A retired source is asked for the locks that were not free when it
  was retired: a host group runs on without a member that was removed (DECISIONS G1430).
  Processes a module started on its own are outside this evidence, as for a restart.
- **Interrupted transfers.** A crash before `b` is written leaves nothing: the transfer record is
  removed at the next start, and so is an unfinished staging directory (every `+transfer-…` and
  `+purge-…` name in `state_root` that no committed transfer owes is removed, with a diagnostic, and
  every `+purging-…` name is settled as under "Retention" above;
  `+` is outside an assignment's characters, so no instance owns such a name). A crash after it is
  completed at the next start, before anything runs: the directory (or the whole staging copy) is
  renamed and a diagnostic says "completed the state transfer to b". When the rename fails there, the
  start is refused. If neither
  directory is there any more (deleted by hand), a diagnostic says "the state directory of b is
  missing", and every start of `b` fails (`error`, `other`, "the state transferred to b is
  missing") without creating an empty directory, until the directory is restored from the backup or
  made empty on purpose.
- **The record.** `xfer-<hash>.cbor` in `store_dir` (`store.cddl`'s `lcn.xfer_record`): the source,
  its assignment, the mode, the bytes and files copied (0 for `move`), the Runtime epoch and the time
  of the transfer. It stays when `b` is retired: retirement keeps audit history (RUNTIME l.3453).
- **Windows.** `move` renames with `MoveFileExW` (write-through, never replacing). `copy` flushes
  every file; directories have no flush there. A reparse point in the source is refused like a link.
  The state transfer and the Package Manager do not handle `\\?\` paths: keep every path they make or read
  below Windows' ordinary limit of 260 characters.

| Refusal at `start` | Code |
|---|---|
| `b` is known to the store without a record of this transfer ("a transfer populates only a new instance"), or was retired | `LOGOS_ERR_INVALID_PARAMS` |
| `a` is unknown, or kept no state assignment ("the transfer source is unknown or kept no state assignment") | `LOGOS_ERR_INVALID_PARAMS` |
| `state_root/<a's assignment>` is not a directory, or a link to one ("the transfer source has no state directory") | `LOGOS_ERR_INVALID_PARAMS` |
| `state_root/<b's assignment>` exists ("the replacement's state directory already exists"): nothing is merged | `LOGOS_ERR_INVALID_PARAMS` |
| `a` still has a realization or its cleanup | `LOGOS_ERR_NOT_READY` |
| `a` is `hosted_dynamic`, has accepted a start, and its restart lock file is missing: an edited `work_dir` or a cleaned `hosts/` is no evidence that its host ended | `LOGOS_ERR_NOT_READY`, naming the file |
| `a` is retired, and a restart lock that was held then is held still, or its file is missing | `LOGOS_ERR_NOT_READY`, naming the file |
| A Module Host of an earlier run may still hold `a`'s state: its restart lock is held | `LOGOS_ERR_NOT_READY`, naming the file |
| Another instance's retained `requested` intent names `a` as its origin (RUNTIME l.3433-3435) | `LOGOS_ERR_NOT_READY` |
| `copy`: `a`'s directory holds an entry other than a directory or a regular file ("…: sub/link") | `LOGOS_ERR_INVALID_PARAMS` |
| `copy`: more than `max_bytes`, 1,000,000 entries or 64 levels, or too little free space | `LOGOS_ERR_MODULE` |
| The store cannot be written, a `copy` cannot read or write a file (the staging directory is removed), or the rename fails | `LOGOS_ERR_MODULE` |

**A restart lock file that is missing** (DECISIONS G1427). The refusal names the file, `<hash>.lock` or
`grp-<uuid>.lock` in `<work_dir>/hosts/`. There are three ways to it:

- `work_dir` was changed. Then the file is in `hosts/` of the old place. Make no new one: put the old
  `work_dir` back for this start, so that the Runtime asks the file that a host may still hold.
- A version before 0.7.0 wrote the store. It made the file only just before a Module Host ran, so there
  is none for an instance whose start ended earlier than that, or that was only stopped. For a host
  group it stored the file's name first, so the store can name a file that was never made.
- The file was there and was lost, for example because somebody cleaned `hosts/`.

The Runtime cannot tell the last two from a Module Host that still runs without its lock file. If one
does and the state is given to a new instance, two hosts write one state and can destroy it. **The sure
way to end every Module Host is to restart the computer.** So a person makes the file, and only after
that, or after making sure in another way that no Module Host runs:

1. Stop the Runtime; with logosd, stop logosd.
2. Either restart the computer, and do step 3 before logosd starts again (stop it, if it starts by
   itself). This is the sure way for everybody. Or look for the processes:

   - Linux, macOS: `ps -A -o pid,user,args | grep logos-module-host`
   - Windows, in PowerShell:
     `Get-CimInstance Win32_Process -Filter "Name='logos-module-host.exe'" | Format-List ProcessId, CommandLine`

   Look for the programs of `runtime.host_programs` in the same way. (`grep` may list itself.) The
   number after `--parent=` is the process id of the Runtime that started the host. Leave a host only
   if that process is another Runtime that still runs, for example a second logosd. End every other
   (`kill <pid>`, on Windows `taskkill /F /PID <pid>`) and look again, until none is left. A program
   that a module started has another name and is not found in this way. If you are not sure, restart
   the computer.
3. Make the file that the message names, empty, as the user that logosd runs as:

   - Linux, macOS: `mkdir -p -m 700 "<work_dir>/hosts"`, then `(umask 077; : > "<file>")`
   - Windows, in PowerShell: `New-Item -ItemType File "<file>"`

   On Windows this gives the file the right access list by itself: a new file takes the list of its
   directory, and the Runtime made `hosts` for its user alone. A file that is moved there from
   elsewhere keeps its old list. If `hosts` is gone too, make it first, with such a list:
   `mkdir "<work_dir>\hosts"`, then
   `icacls "<work_dir>\hosts" /inheritance:r /grant:r "$(whoami):(OI)(CI)F"`.
4. Start again. With another file missing the refusal comes again and names that one.

A start of an instance itself is not refused when its file is gone: the file is made again, or a new
one for a host group, and one diagnostic names the missing one. If a host of an earlier run still runs,
that start does not see it, so do steps 1 and 2 then as well.

A held restart lock stays refused until the process holding it is gone: nothing ends a host of an
earlier run. Find it with `lsof <file>` or `fuser <file>`, end it, and start again (RUNTIME l.2568,
l.912). For an intent that names `a`, stop or retire that instance while the Runtime runs, then
start again. A refused start runs nothing (RUNTIME l.3955) and leaves the store and both directories
as they were; a `LOGOS_ERR_MODULE` after the write leaves the rename to the next start.


## Moving kept state while the Runtime runs

`state_transfers` needs the Runtime stopped and a replacement that the configuration names. An instance that
a module made with `create_module` on a package pin, as an app's install does, has another way (DECISIONS
G1504 to G1506). It is for in-process hosts, in `runtime/host.nim`; the C ABI does not have it.

**What a retirement keeps.** For such an instance, with a state assignment, its tombstone keeps the module, the
package selection that the instance was first accepted with (its version, manifest commitment and signer), the
order and the time of the retirement, and the **floor**: the highest version whose start was accepted on that
state, if any was. A start that was accepted counts although it then failed. An instance that was only stopped
raises no floor. A configured instance keeps none of this: its state is the operator's.

**`runtimeUpgradeInstance(rt, request)`** names one retired instance as `source`, and the module, the package
pin, the placement, the value root of the expected manifest commitment and the expected signer key. The Runtime
asks the Package Manager for the package's handoff and verifies it, as for a `create_module`. Then it makes a
new instance and moves the source's directory into its fresh assignment. It refuses, with nothing changed:

| `refusal` | When |
|---|---|
| `no-facts` | the source was retired by a build before G1504, or was no such instance |
| `no-state` | its directory is gone: it was moved before, or purged |
| `being-moved` | an earlier move of it is made and its rename is still owed; `movingTo` names the instance |
| `other-package` | the pin names another package than the state's |
| `other-publisher` | the installed package is signed neither by the state's own signer nor by `requireSigner`, another key that the owner named |
| `floor` | the pin's version is lower than the floor. The same version is taken, another build of it too |

Without a `refusal` the error's code says what it was: `INVALID_PARAMS` for a source that is live or unknown, for
another module, and for a package whose manifest is not the expected one; `NOT_READY` while a Module Host may
still hold the state (DECISIONS G1430); `MODULE_ERROR` when something could not be written, or when the Package
Manager gave no handoff. An error with `unknown` set is none of these: no answer was received. Then
`runtimeReplacementOf(rt, source)` tells later whether the move was made, in another run too.

- **Whoever calls it decides.** The Runtime asks no authority for the move. The new instance's first start meets
  every check that a created instance's start meets.
- **What the new instance gets.** The files only, as after `state_transfers`: no grant, permission setting,
  configuration or route of the old one. It can be retired and its state moved on in the same way. The floor
  goes with the state.
- **Order.** The record of the move is written, then one write makes the instance, then the directory is
  renamed. After that write the answer is always a success. With `directoryOwed` the rename has failed. The new
  instance then does not start on an empty directory: each start of it, and each start of the Runtime, tries the
  rename again. Until it succeeds a start fails with "the state moved to this instance is not in place yet", and the
  diagnostic has the system's words. The Runtime itself comes up without that instance. An entry of
  `state_transfers` that names such a source is refused: its state is owed to another instance.

`runtimeRetiredStates(rt, module)` lists what the retired instances of a module left, in the order of their
retirement; without a module it lists all, also those of an earlier build, whose module nobody knows.
`runtimeInstanceFacts(rt, instance)` gives what a retirement of a live instance would keep, so a host can ask
before it whether the state could be moved. `created` is false for an instance that the configuration
names. Without `facts` a retirement keeps nothing that could be moved on.

## Observation

What a module sees through Runtime Control's observation methods (DECISIONS I86; RUNTIME §9.3). None
of it is configurable in this file; the limits below are the Runtime's (RUNTIME l.3252-3254 asks for
them to be documented).

- **Lists.** `list_modules` and `list_routes` answer from one snapshot made when the first page is
  asked for, after the method's authority, the filters and each record's visibility; later pages
  come from that snapshot, so an instance created after it does not appear and nothing is reordered
  (l.3262-3271). Every page applies the caller's current authority again: a record it may no longer
  observe is left out, and a continuation is given only while a record it may observe remains. A
  route is listed while its record is kept, its ended state included.
- **Cursors.** A `next_cursor` is a random 43-character token that continues only the query that
  made it: the same consumer instance, method, filters and limit (a `provider` filter without
  `runtime_instance_id` is the same as one naming this Runtime). Anything else, an expired cursor
  and one whose snapshot was reclaimed are `LOGOS_ERR_INVALID_PARAMS` without detail.
- **Limits.**

  | Limit | Value |
  |---|---|
  | records per page, when `limit` is absent | 100 (1 to 1000 when present) |
  | bytes of records in one page | 4 MiB |
  | retained snapshots per consumer instance | 8, and 8 MiB |
  | retained snapshots in all | 256, and 64 MiB |
  | a snapshot not paged for | 10 minutes, then it expires |
  | a snapshot's life | 1 hour, then it expires |
  | `observe_end` registrations per consumer instance | 1024 |
  | `observe_end` registrations in all | 16384 |

  A first page that needs a continuation is retained; past a consumer's own allowance its least
  recently used snapshot is dropped to make room (its cursors become invalid); past the allowance in
  all, after expired snapshots are reclaimed, the request is `LOGOS_ERR_MODULE` and no other
  consumer's snapshot is touched. A page whose first record alone exceeds the page bytes is
  `LOGOS_ERR_MODULE`. A consumer's snapshots end with its execution attempt (a stop, a failure, a
  restart). Past an `observe_end` limit the registration is `LOGOS_ERR_MODULE` and changes nothing
  (INTERFACE l.1451-1452). Nothing here is persisted.
- **Execution summary.** `get_execution_summary` reports `selection.implementation` as the
  strategy the Module Loader realizes the instance with (`direct_static`, `direct_dynamic`, or
  `hosted_dynamic`). The Loader instance itself, which the Runtime's bootstrap mechanism realizes,
  reports `implementation-specific` (RUNTIME l.203, l.3388-3393; DECISIONS G57, I89). For a resolved
  package-backed instance, `selection` also carries `package` (`package`, `version`) and `signer`
  (`profile`, `public_key`) from the authenticated Package Manager handoff retained for that instance
  (DECISIONS G351, G692); non-package instances and unresolved configured package placeholders omit both.
  `realization` is `current` while the Runtime owns a realization for the instance, a cleanup still
  within its deadline included; `unknown` while a `realize` has not been answered, a bind,
  initialization or cleanup has outlived its deadline (DECISIONS G180), or the Loader's answer about
  the realization was lost or its Loader failed (DECISIONS G246, G252); `absent` otherwise.
- **A realization change is a commit.** When `realization` changes without a lifecycle transition (the
  late end of a startup past its deadline, a dynamic bind returning), the instance's execution revision advances and the
  change is persisted (DECISIONS G227, interim). A guarded `start_module`, `recover_module` or
  `retire_module` prepared with the revision read before it is `LOGOS_ERR_INVALID_PARAMS`: read the
  revision again (`get_readiness`, `get_execution_summary`) and retry.
- **Failure text.** A module record carries the failure classification. Its `reason` is the
  Runtime's or the module's own text, cut to 512 bytes. A typed Module Loader error is classified
  `loader-<code>`, `loader-artifact-unavailable` for instance (RUNTIME l.3607), except a failed
  `_MODULE_init`, which is `initialization-failed`. A `loader-<code>` carries no `reason`, since the
  Loader's message may name host paths (RUNTIME l.1793-1796): the message stays in the Runtime's
  diagnostics and is not persisted. An `initialization-failed` has the Runtime's own sentence,
  `_MODULE_init() failed with` and the code. What a failed `_MODULE_init` itself said is one diagnostic line: "the
  initialization of *instance* failed: *code*: "*message*" (text from *instance*)", the message cut to
  256 bytes (DECISIONS G796). It is nowhere else, so a module should say there which value it refused,
  never a secret one. A failure of the bootstrap mechanism while it realizes the Loader itself is
  `other` (DECISIONS G57). A consumer of
  module records, readiness results, module-state events or execution summaries must treat a
  classification it does not recognize as an unspecified failure and never derive a restart policy
  from its spelling (RUNTIME l.3610): later specs may add classifications, as Tier 4b added
  `host-terminated` (DECISIONS G268).
- **`describe_provider`** returns the call surface validated when the provider was last bound, kept
  after it stops (RUNTIME l.505); before any bind it is `LOGOS_ERR_NOT_READY`, once the caller
  holds a `discover` allow for each contract the record expects (otherwise `LOGOS_ERR_NOT_AUTHORISED`,
  which does not say whether it was bound).
- **Permission settings in direct mode, without a profile.** Every instance has permission settings at
  revision 1, with no permission, `applied` (RUNTIME l.2468): no permission profile is selected, so a
  replacement that names a permission is `LOGOS_ERR_INVALID_PARAMS` (l.2462) and one with `[]` at
  revision 1 changes nothing (DECISIONS G229). `applied` with `[]` claims no containment: direct
  modules are trusted in-process code (SECURITY l.204; RUNTIME l.1536, l.2472).
  `get_execution_permissions` is `unavailable`. A target on another Runtime is
  `LOGOS_ERR_INVALID_PARAMS` (DECISIONS G228, interim).
- **Permission settings with a profile** (RUNTIME l.2450-2532; DECISIONS I93, G281-G285;
  `docs/PERMISSIONS.md`). Each instance's settings are its own, saved before any reply.
  - *Replacement.* `update_permission_settings` with an array that is not ascending, repeats a name,
    names a permission the profile does not define or has constraints its definition does not admit,
    is `LOGOS_ERR_INVALID_PARAMS` without detail and saves nothing. One with a stale
    `expected_revision` is answered with the response's error arm, `stale-revision` with the current
    revision (RUNTIME l.1818-1822; DECISIONS I108), and saves nothing. Repeating the saved `pending` or `applied` array returns the state unchanged. Anything
    else is a new revision, and its status follows what is left of the instance's realization: none
    (`unloaded`, or `error` with its cleanup complete) `applied` at once, to be enforced at the next
    start; `loaded` or `ready` `pending`, and the instance is stopped at once, keeping its intent and
    origin, with no failure classification; `stopping`, or `error` with its cleanup running,
    `pending` until that stop or cleanup ends; `stopping` past its stop deadline (`cleanup-timeout`)
    or `error` with `cleanup-failed` `failed` at once. Widening and narrowing alike stop the instance. The engine never restarts it:
    resumption is `recover_module` by orchestration ("Orchestration duties").
  - *Settlement.* `pending` becomes `applied` once nothing of the realization is left, and `failed`
    (with `failure: "enforcement-failed"`) when its stop passes the stop deadline: the old
    realization may persist with its old access, so the late end of its cleanup completes the stop,
    `unloaded` with `permission-enforcement-failed`, and restores nothing. A permission no active point enforces makes the settings `failed`
    once nothing is left. `failed` stays until a replacement is accepted; an `unloaded` instance whose
    settings fail gets the classification `permission-enforcement-failed`.
  - *Hosted instances* (DECISIONS G285, G275; part 4b-4c). A `hosted_dynamic` instance whose stop
    passes its deadline has its Module Host ended by force. Its realization stays until that end is
    confirmed, so a replacement meanwhile is `pending`, and the settings become `applied`, not
    `failed`, once the release completes. The same holds at the shutdown grace and after the Module
    Loader's loss. Past a deadline the instance is `stopping` with `cleanup-timeout` until then, and
    `unloaded` after. When a hosted release fails and nothing ends
    its host (`cleanup-failed`), the settings are `failed` as for a direct one. A hosted instance
    restored with its restart lock held keeps `pending` settings until the lock is taken; they settle
    then and the event is published.
  - *Admission.* A start or recovery of an instance whose settings are `failed` is
    `LOGOS_ERR_NOT_AUTHORISED` with the classification `permission-enforcement-failed`, and of one
    whose settings lack host-ambient `LOGOS_ERR_NOT_AUTHORISED` with `authority-denied`, before any
    authority is asked; the instance stays `unloaded` (or `error`), its intent kept, and a diagnostic
    names what is lacking. Otherwise the execution decision covers the execution scope and one
    permission scope per saved setting (DECISIONS G217): under `capability-authority`, one rule or one
    grant must allow all of them (G207).
  - *The snapshot.* `get_execution_permissions` answers each realization with the permissions its
    admission installed: the saved settings at that admission, or the narrower constraints the
    authority allowed (DECISIONS G282). A replacement does not change a running realization's
    snapshot; it stops the realization. An authority renewal that narrows an installed permission
    ends the execution like a denial.
  - *Revocation.* A grant or policy change that ends the execution authorization stops the instance
    (`authority-revoked`), whatever its settings' status; `pending` is no grace period (l.2529).
  - *Authority.* Each method is authorized for its target, as a lifecycle request for an update and
    an observation for a read (l.2508); settings authority grants no start, and changes no
    intent. A target on another Runtime is `LOGOS_ERR_INVALID_PARAMS`.

### Runtime Control subscriptions

A module subscribes to the Runtime Control events through the binding it received at initialization
(INTERFACE §2.5, applied by l.3868; DECISIONS I86, part 7b). The six event names are accepted.
`permission_settings_changed_event` follows every committed change of an instance's saved settings or
their status, in commit order, while a profile is selected (RUNTIME l.2531-2532; DECISIONS I93);
without one it is never produced, the settings being constant (DECISIONS G229).
`configuration_state_changed_event` follows every committed configuration revision, with the state's
summary and never a value.

- **Activation.** `subscribe` asks the event's own decision first, without a subject: a denial is
  `LOGOS_ERR_NOT_AUTHORISED`, as is a name that is not a Runtime Control event. A narrowed allow
  activates the subscription and filters what it receives.
- **What is delivered** (RUNTIME l.3362, l.3589-3591; DECISIONS G161, G226). An event reaches a
  subscriber only while the subscriber may observe its exact subject: an instance event's module and
  instance, a route event's route, provider module and provider. An `inventory_changed` hint also
  needs the matching list method's authority for at least one affected record (l.3277), and carries
  only the collection. Each event is judged when the change is committed and again just before its
  handler runs if the decisions changed meanwhile (a new policy, a revocation, an expiry), so a
  revoked subscriber gets nothing more. Under an authority that issues only single-use decisions, each
  delivery costs an evaluation.
- **When and where handlers run** (DECISIONS G178, interim). After the change is committed and
  persisted, never inside the operation that made it and never on the Runtime thread, so a handler may
  call Runtime Control. The Runtime runs handlers on its own pool of event workers (up to 64 threads,
  started on demand), one handler at a time per subscription, in commit order. Several hints of one
  collection waiting for a busy handler become one.
- **A handler that falls behind loses its subscription** (DECISIONS G225). Each subscription
  queues at most 256 events for its handler (and 256 waiting for an authority's decision); one more
  ends the subscription: its queued events are discarded, nothing more is delivered, and the Runtime
  records the diagnostic "Runtime Control subscription *id* of *instance* lost: its handler fell
  behind (G225)". The binding reports the end with `MODULE_ERROR` to the handler registered with
  `observe_subscription_end`, once, on an event worker (INTERFACE l.1472-1481); `unsubscribe` of it is
  `LOGOS_OK` once. An event decision that no longer allows the event at all (a deny, a refusal, a
  failed evaluation) ends the subscription the same way with `NOT_AUTHORISED`; one that allows only
  some subjects filters them. A Module Host reports the end in the host, as in process. An observer
  that lost a subscription, or cannot be sure it saw every event, must query (`list_modules`,
  `list_routes`, `get_execution_summary`) and resubscribe, periodically when it cannot rule out a
  loss (RUNTIME l.3283-3286). An `inventory_changed` subscription holds at most one pending hint per collection, so a
  slow handler alone never loses it; past 1024 distinct affected records behind one pending hint the
  hint is still delivered while one of them stays visible, and the subscription is lost when none is. The
  routes of Open Admission consumers have half of those places; of a further one the provider is kept, by
  which the hint is judged as well. A denied list method costs the subscriber hints, never the
  subscription (DECISIONS G1370).
- **Limits.**

  | Limit | Value |
  |---|---|
  | subscriptions per module instance | 32 |
  | subscriptions in all | 1024 |
  | events queued for one subscription's handler | 256 |
  | events of one subscription waiting for a decision | 256 |
  | distinct affected records behind one pending hint | 1024 |
  | event workers in all | 64 |
  | event workers running one subscriber's handlers at once | 4 |
  | events one subscription delivers before others get a turn | 16 |

  Past a subscription limit `subscribe` is `LOGOS_ERR_MODULE`; a subscription the Runtime ended still
  counts until it is unsubscribed or its subscriber's execution attempt ends.
- **Lifetime.** A subscription ends when its subscriber leaves `loaded` or `ready`, before that change
  is observable, so a module never receives the event of its own stop; `unsubscribe` of it stays
  `LOGOS_OK`, also inside `_MODULE_destroy`. The Runtime waits for a running handler before it calls
  the subscriber's `_MODULE_destroy` and before it shuts down; that wait counts toward the stop's
  deadline, so a handler that does not return in time leaves the stop `stopping` with
  `cleanup-timeout` until it returns, as a call still running does (DECISIONS G180). A subscription never
  unsubscribed is freed when its subscriber's execution attempt ends. Nothing here is persisted.
