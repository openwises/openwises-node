package hub

import (
	"encoding/json"
	"errors"
	"time"

	"openwises/platform/internal/connectivity"
)

// ProviderScheduler ports instance_network_reports.ProviderScheduler:
// the bounded provider publication loop over the reports queue.

// SchedulerRegistry is the connectivity registry surface the scheduler
// drives (*connectivity.Registry satisfies it).
type SchedulerRegistry interface {
	Enroll(instanceID, owner string, local []string, routerWAN, observedEgress *string, consent bool) (map[string]any, error)
	Reconcile(instanceID, owner string, ports connectivity.ReconcilePorts) (string, error)
	Suspend(instanceID, owner string) error
	TouchPublication(instanceID, owner string) (map[string]any, error)
	RouteMode() string
}

// ClassifiedRegistry is the #28 F3-a trusted verdict surface
// (*connectivity.Registry satisfies it). The verdict is produced only at
// the registry's enumerated return sites; the scheduler never inspects
// an error chain, error text or panic value. A registry without it is
// treated as VerdictUnclassified for every result (legacy behaviour).
type ClassifiedRegistry interface {
	EnrollClassified(instanceID, owner string, local []string, routerWAN, observedEgress *string, consent bool) (map[string]any, connectivity.Verdict, error)
	ReconcileClassified(instanceID, owner string, ports connectivity.ReconcilePorts) (string, connectivity.Verdict, error)
}

// SchedulerPublisher is the publication surface (the installer
// directory satisfies it).
type SchedulerPublisher interface {
	connectivity.PublisherPort
	WithdrawCurrent(instanceID, owner string) error
}

// SchedulerTunnel is the tunnel broker surface.
type SchedulerTunnel interface {
	connectivity.TunnelPort
	Suspend(instanceID, owner string) error
	Usable(instanceID, hostname string) bool
}

// Renewals is the paid-entitlement sync surface.
type Renewals interface {
	Tick(limit int) (int, error)
}

// BoundedPort is implemented by provider ports carrying the bounded
// timeout the scheduler validates (Python's timeout_seconds attr).
type BoundedPort interface {
	TimeoutSeconds() float64
}

func checkBoundedPort(port any) error {
	bp, ok := port.(BoundedPort)
	if !ok {
		return errors.New("Trusted bounded provider ports required")
	}
	if t := bp.TimeoutSeconds(); !(t > 0 && t <= 3) {
		return errors.New("Trusted bounded provider ports required")
	}
	return nil
}

// ProviderScheduler is the scheduler本体.
type ProviderScheduler struct {
	Reports   *NetworkReports
	Registry  SchedulerRegistry
	Publisher SchedulerPublisher
	DNS       connectivity.DNSPort
	Verifier  connectivity.ProofVerifierPort
	Renewals  Renewals
	Tunnel    SchedulerTunnel
	Enabled   bool
	// IDE (optional) converges node cloud IDE hostnames each tick
	// (idehosts.go); its failures never stop the publication queue.
	IDE IDESyncer

	// Guard (optional, 2026-12-04 Hanoi #3): an authority refusal that is
	// only an expired license on a node with a recent heartbeat never
	// suspends the node or rotates its tunnel secret; the owner's license
	// is renewed and the job waits (admin alert: nodealerts license kind).
	Guard LiveNodeGuard

	// logf is the optional suspend/cleanup observability sink (Q19
	// CW01). nil stays silent. Install it with SetLogger before Tick or
	// Run start; it is not synchronised for concurrent replacement.
	logf func(format string, args ...any)
}

// LiveNodeGuard decides and repairs an expired-license refusal on a live
// node (liveentry wires it to the license bindings and the owner's tier
// license sync).
type LiveNodeGuard interface {
	// ExpiredButLive: the binding is active and owned by ownerID, its
	// entitlement has ended, and the node sent a heartbeat within
	// LiveNodeWindow.
	ExpiredButLive(instanceID, ownerID string) bool
	// Renew runs the owner's license renewal (best effort).
	Renew(instanceID, ownerID string)
}

// LiveNodeWindow is the heartbeat age under which an expired-license
// refusal never suspends a node.
const LiveNodeWindow int64 = 24 * 3600

const eventLiveDenyDeferred = "hub.scheduler.deferred reason=expired_license_live_node"

// liveDeny defers a Deny on a live node whose license only expired.
func (s *ProviderScheduler) liveDeny(job *Job) bool {
	if s.Guard == nil {
		return false
	}
	defer func() { _ = recover() }()
	if !s.Guard.ExpiredButLive(job.InstanceID, job.OwnerID) {
		return false
	}
	s.Guard.Renew(job.InstanceID, job.OwnerID)
	job.Deferred = true
	s.observe(eventLiveDenyDeferred)
	return true
}

// SetLogger installs the suspend/cleanup observability logger, the same
// shape as connectivity.Registry.SetLogger. Production wiring passes the
// process logger; a nil logger stays silent. Lines carry only fixed
// package constants (event, reason, step, outcome): never a provider
// error, a panic value, an instance/owner/job/payload value, an address
// or a credential. They observe control flow only; they do not prove a
// queue commit, a provider-side cleanup or a recovery.
func (s *ProviderScheduler) SetLogger(logf func(format string, args ...any)) {
	s.logf = logf
}

// suspendReason is the closed set of suspendPath entries in process.
type suspendReason string

const (
	reasonNotAllowed suspendReason = "consent_not_allowed"
	reasonFreshness  suspendReason = "freshness_invalid"
	reasonPayload    suspendReason = "payload_invalid"
	reasonEnroll     suspendReason = "enroll_failed"
	reasonReconcile  suspendReason = "reconcile_failed"
	reasonPanic      suspendReason = "process_panic"

	// #28 F3-a reasons.
	reasonNetwork              suspendReason = "network_invalid"
	reasonAuthorityDenied      suspendReason = "authority_denied"
	reasonAuthorityDeniedRetry suspendReason = "authority_denied_retry"
)

// tunnelAction is the closed per-reason tunnel action of suspendPath
// (#28 F3-a, design R4.3). The zero value is the legacy action.
type tunnelAction uint8

const (
	// actionLegacySuspend is today's SchedulerTunnel.Suspend (Disable).
	actionLegacySuspend tunnelAction = iota
	// actionSkipListing (L): listing withdraw only, no tunnel call.
	actionSkipListing
	// actionSkipNewDenyParked: a new R site whose tunnel action is
	// parked (R3.2); listing withdraw only, no tunnel call.
	actionSkipNewDenyParked
)

// tunnelActionFor is the total reason -> tunnel action table. Any
// reason not listed (including a future one) is the legacy action.
func tunnelActionFor(reason suspendReason, knownDeny bool) tunnelAction {
	switch reason {
	case reasonPayload, reasonNetwork:
		return actionSkipListing
	case reasonPanic:
		if knownDeny {
			return actionLegacySuspend
		}
		return actionSkipListing
	case reasonAuthorityDeniedRetry:
		return actionSkipNewDenyParked
	}
	return actionLegacySuspend
}

// cleanupStep is the closed set of suspendPath cleanup steps.
type cleanupStep string

const (
	stepRegistrySuspend   cleanupStep = "registry_suspend"
	stepPublisherWithdraw cleanupStep = "publisher_withdraw"
	stepTunnelSuspend     cleanupStep = "tunnel_suspend"
)

// cleanupOutcome labels one contained cleanup step.
type cleanupOutcome string

const (
	outcomeOK    cleanupOutcome = "ok"
	outcomeError cleanupOutcome = "error"
	outcomePanic cleanupOutcome = "panic"

	// #28 F3-a: the tunnel step was not called by design.
	outcomeSkippedListing       cleanupOutcome = "skipped_listing"
	outcomeSkippedNewDenyParked cleanupOutcome = "skipped_new_deny_parked"
)

// Fixed event formats; every argument is one of the constants above.
const (
	eventSuspendFormat        = "hub.scheduler.suspend reason=%s"
	eventCleanupFailedFormat  = "hub.scheduler.cleanup_failed reason=%s step=%s outcome=%s"
	eventCleanupSkippedFormat = "hub.scheduler.cleanup_skipped reason=%s step=%s outcome=%s"
)

// observe emits one fixed line. Only plain strings from the closed sets
// are passed; a failing or panicking sink is contained here so it can
// never break cleanup, Finish(false) or the next job.
func (s *ProviderScheduler) observe(format string, args ...string) {
	if s.logf == nil {
		return
	}
	defer func() { _ = recover() }()
	vals := make([]any, len(args))
	for i, a := range args {
		vals[i] = a
	}
	s.logf(format, vals...)
}

// NewProviderScheduler validates the bounded provider ports in
// Python's order when enabled: tunnel mode checks the verifier only,
// direct mode checks dns and verifier.
func NewProviderScheduler(reports *NetworkReports, registry SchedulerRegistry, publisher SchedulerPublisher, dns connectivity.DNSPort, verifier connectivity.ProofVerifierPort, renewals Renewals, tunnel SchedulerTunnel, enabled bool) (*ProviderScheduler, error) {
	s := &ProviderScheduler{
		Reports: reports, Registry: registry, Publisher: publisher,
		DNS: dns, Verifier: verifier, Renewals: renewals, Tunnel: tunnel,
		Enabled: enabled,
	}
	if enabled {
		if registry.RouteMode() == "tunnel" {
			if err := checkBoundedPort(verifier); err != nil {
				return nil, err
			}
		} else {
			if err := checkBoundedPort(dns); err != nil {
				return nil, err
			}
			if err := checkBoundedPort(verifier); err != nil {
				return nil, err
			}
		}
	}
	return s, nil
}

// TickResult mirrors the scheduler tick dict.
type TickResult struct {
	Processed int
	Published int
}

func (s *ProviderScheduler) steady(job *Job) bool {
	if job.Digest == "" || job.Digest != job.PublishedDigest {
		return false
	}
	entry, err := s.Registry.TouchPublication(job.InstanceID, job.OwnerID)
	if err != nil || entry == nil {
		return false
	}
	if s.Tunnel != nil {
		hostname, _ := entry["hostname"].(string)
		if !s.Tunnel.Usable(job.InstanceID, hostname) {
			return false
		}
	}
	return true
}

// suspendPath is best-effort cleanup (G5 D2b). Each step is contained
// on its own: a returned error is not acted on and a panic is recovered,
// so one failing step never skips the later steps, never escapes Tick
// and never prevents Finish(false) or the next queued job. Cleanup can
// still fail; visibility still requires a successful queue commit.
// CW01: the entry reason and each failed step (error vs panic) are
// recorded with fixed constants only; the error/panic value itself is
// only compared with nil and is never formatted.
// #28 F3-a: the tunnel step follows tunnelActionFor; a skipped step is
// recorded with a fixed constant and makes no tunnel/provider call.
func (s *ProviderScheduler) suspendPath(job *Job, reason suspendReason, knownDeny bool) {
	job.FailureCode = string(reason)
	s.observe(eventSuspendFormat, string(reason))
	s.recordCleanup(reason, stepRegistrySuspend, containCleanup(func() error { return s.Registry.Suspend(job.InstanceID, job.OwnerID) }))
	s.recordCleanup(reason, stepPublisherWithdraw, containCleanup(func() error { return s.Publisher.WithdrawCurrent(job.InstanceID, job.OwnerID) }))
	if s.Tunnel != nil {
		switch tunnelActionFor(reason, knownDeny) {
		case actionSkipListing:
			s.observe(eventCleanupSkippedFormat, string(reason), string(stepTunnelSuspend), string(outcomeSkippedListing))
		case actionSkipNewDenyParked:
			s.observe(eventCleanupSkippedFormat, string(reason), string(stepTunnelSuspend), string(outcomeSkippedNewDenyParked))
		default:
			s.recordCleanup(reason, stepTunnelSuspend, containCleanup(func() error { return s.Tunnel.Suspend(job.InstanceID, job.OwnerID) }))
		}
	}
}

func (s *ProviderScheduler) recordCleanup(reason suspendReason, step cleanupStep, outcome cleanupOutcome) {
	if outcome != outcomeOK {
		s.observe(eventCleanupFailedFormat, string(reason), string(step), string(outcome))
	}
}

// containCleanup runs one cleanup step, recovers a panic from it and
// labels the result. Neither the returned error nor the panic value is
// inspected beyond a nil comparison.
func containCleanup(step func() error) (outcome cleanupOutcome) {
	defer func() {
		if recover() != nil {
			outcome = outcomePanic
		}
	}()
	if step() != nil {
		return outcomeError
	}
	return outcomeOK
}

// Tick ports ProviderScheduler.tick.
func (s *ProviderScheduler) Tick(limit int) (TickResult, error) {
	if !s.Enabled {
		return TickResult{}, nil
	}
	if limit < 1 || limit > 25 {
		return TickResult{}, errors.New("Bounded provider batch required")
	}
	if s.Renewals != nil {
		if _, err := s.Renewals.Tick(100); err != nil {
			return TickResult{}, err
		}
	}
	if s.IDE != nil {
		s.syncIDE()
	}
	result := TickResult{}
	for i := 0; i < limit; i++ {
		jobs, err := s.Reports.ClaimJobs(1)
		if err != nil {
			return result, err
		}
		if len(jobs) == 0 {
			break
		}
		job := jobs[0]
		if !s.Reports.JobCurrent(job) {
			continue
		}
		result.Processed++
		success := s.process(job)
		if job.Deferred {
			if err := s.Reports.Defer(job, RebindDeferDelay); err != nil {
				return result, err
			}
			continue
		}
		committed, err := s.Reports.Finish(job, success)
		if err != nil {
			return result, err
		}
		if committed {
			result.Published++
		}
	}
	return result, nil
}

// syncIDE runs one bounded IDE hostname step, contained.
func (s *ProviderScheduler) syncIDE() {
	defer func() {
		if recover() != nil {
			s.observe(eventIDESyncFailed)
		}
	}()
	if _, err := s.IDE.SyncIDE(5); err != nil {
		s.observe(eventIDESyncFailed)
	}
}

const eventIDESyncFailed = "hub.scheduler.ide_sync failed"

const eventRebindDeferred = "hub.scheduler.deferred reason=owner_rebind"

// process (#28 F3-a order): knownDeny is read from the plain Allowed
// field before anything else, so a known-deny job never reaches A.Now
// and a later panic cannot downgrade it. A trusted Deny verdict sets
// knownDeny before suspendPath. A Deny with an error keeps the legacy
// tunnel action (authority_denied); a Deny without an error is a new R
// site whose tunnel action is parked (authority_denied_retry).
func (s *ProviderScheduler) process(job *Job) (success bool) {
	job.FailureCode = "publication_pending"
	knownDeny := !job.Allowed
	defer func() {
		if recover() != nil {
			s.suspendPath(job, reasonPanic, knownDeny)
			success = false
		}
	}()
	if knownDeny {
		s.suspendPath(job, reasonNotAllowed, true)
		return false
	}
	age := s.Reports.A.Now() - job.SeenAt
	if age < 0 || age > FreshnessWindow {
		// A node changing owner cannot report for the new owner until
		// its agent applies the owner rebind: a stale report then is
		// expected, not an outage. The job waits (no attempt counted,
		// nothing suspended or disabled) while the rebind is open and
		// for one freshness window after it is done (spec 10.4: the
		// connector never stops during a transfer).
		if age > 0 && s.Reports.RebindGrace(job.InstanceID) {
			job.Deferred = true
			s.observe(eventRebindDeferred)
			return false
		}
		s.suspendPath(job, reasonFreshness, false)
		return false
	}
	// Credential revocation is a new authority refusal, not a change to the
	// registry's existing device/authority cleanup classification.
	if !s.Reports.JobCredentialsCurrent(job) {
		if !s.Reports.JobCurrent(job) {
			return false
		}
		s.suspendPath(job, reasonAuthorityDeniedRetry, true)
		return false
	}
	if s.steady(job) {
		return true
	}
	var local []string
	if err := json.Unmarshal([]byte(job.Payload), &local); err != nil {
		s.suspendPath(job, reasonPayload, false)
		return false
	}
	verdict, err := s.enroll(job, local)
	if verdict == connectivity.VerdictDeny {
		if s.liveDeny(job) {
			return false
		}
		knownDeny = true
		s.suspendPath(job, denyReason(err), true)
		return false
	}
	if err != nil {
		reason := reasonEnroll
		if verdict == connectivity.VerdictNonAuthority {
			reason = reasonNetwork
		}
		s.suspendPath(job, reason, false)
		return false
	}
	var tunnelPort connectivity.TunnelPort
	if s.Tunnel != nil {
		tunnelPort = s.Tunnel
	}
	state, verdict, err := s.reconcile(job, connectivity.ReconcilePorts{
		DNS: s.DNS, Verifier: s.Verifier, Publisher: s.Publisher, Tunnel: tunnelPort,
	})
	if verdict == connectivity.VerdictDeny {
		if s.liveDeny(job) {
			return false
		}
		knownDeny = true
		s.suspendPath(job, denyReason(err), true)
		return false
	}
	if err != nil {
		s.suspendPath(job, reasonReconcile, false)
		return false
	}
	return state == "published"
}

// denyReason maps a trusted Deny to its reason: with an error it is the
// legacy R path (authority_denied); without one it is the new R site.
func denyReason(err error) suspendReason {
	if err != nil {
		return reasonAuthorityDenied
	}
	return reasonAuthorityDeniedRetry
}

func (s *ProviderScheduler) enroll(job *Job, local []string) (connectivity.Verdict, error) {
	if c, ok := s.Registry.(ClassifiedRegistry); ok {
		_, verdict, err := c.EnrollClassified(job.InstanceID, job.OwnerID, local, nil, nil, true)
		return verdict, err
	}
	_, err := s.Registry.Enroll(job.InstanceID, job.OwnerID, local, nil, nil, true)
	return connectivity.VerdictUnclassified, err
}

func (s *ProviderScheduler) reconcile(job *Job, ports connectivity.ReconcilePorts) (string, connectivity.Verdict, error) {
	if c, ok := s.Registry.(ClassifiedRegistry); ok {
		return c.ReconcileClassified(job.InstanceID, job.OwnerID, ports)
	}
	state, err := s.Registry.Reconcile(job.InstanceID, job.OwnerID, ports)
	return state, connectivity.VerdictUnclassified, err
}

// Run ports ProviderScheduler.run: tick every 10 seconds until the
// stop channel closes.
func (s *ProviderScheduler) Run(stop <-chan struct{}) TickResult {
	if !s.Enabled {
		return TickResult{}
	}
	result := TickResult{}
	for {
		select {
		case <-stop:
			return result
		default:
		}
		if r, err := s.Tick(10); err == nil {
			result = r
		}
		select {
		case <-stop:
			return result
		case <-time.After(10 * time.Second):
		}
	}
}
