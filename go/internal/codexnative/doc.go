// Package codexnative ports only NativeClient configuration RPCs from actual
// platform/app/codex_runtime.py (2d341f87) and ConfigPlan.rpc_write_params from
// codex_config.py (d781b7c9). There is no exported generic Call: only initialize,
// initialized, config/read, fixed three-edit config/batchWrite, and current
// account/read(refreshToken:false) metadata are emitted.
// New's transport must already belong to a checked runtime owner; it grants no
// process, home, account, credential, marker or filesystem authority. The parent
// must separately verify CLI identity, layers/effective policy, ownership and
// actual post-write filesystem contents. This package imports no runtimes.
//
// Native file-version tokens come only from the same client's actual read;
// callers cannot manufacture snapshots or supply arbitrary expectedVersion,
// filePath/reloadUserConfig. Missing user-layer versions remain readable DATA
// but cannot authorize writes. Each token is one-use and invalidated by a new
// read. A write failure after sending may have applied: ErrOutcomeUnknown is
// never a retry request. A native error result is ErrRejected without raw text.
//
// Explicit strict deltas: object responses and matching integer IDs, unique
// JSON members/user layer, finite bounded frames/notifications/depth, required
// nonempty version for writes, and only the planner's three legacy-provider
// keys. Source initialize clientInfo name is intentionally OpenWises-branded;
// the existing provider namespace "openwises" remains named compatibility. None
// of this is native login/inference, entitlement or a verified-ownership marker.
package codexnative
