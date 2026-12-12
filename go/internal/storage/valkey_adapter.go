package storage

import (
	"context"
	"strconv"
	"strings"
	"time"

	valkey "github.com/valkey-io/valkey-go"
)

// ValkeyEphemeral is the EphemeralStore over the official valkey-go
// client. Key layout (all keys carry a TTL, per the contract):
//
//	wpi:sess:<opaque id>   session record (subject, plane, ttl)
//	wpi:ott:<opaque id>    one-time token payload
//	wpi:rl:<key>:<window>  rate-limit counter for one fixed window
//
// Status in this slice: compile-verified against valkey-go v1.0.79 but
// NOT live-verified — no Valkey instance owned by this migration line
// exists on xt yet, and no other line's instance was borrowed for a
// test. The contract suite in ephemeral_test.go runs against
// MemoryEphemeral and is written to run unchanged against this adapter
// once a dedicated instance exists (set OPENWISES_TEST_VALKEY_ADDR).
type ValkeyEphemeral struct {
	client valkey.Client
	now    func() int64
}

// NewValkeyEphemeral wraps an existing client (the caller owns dialing
// and closing). now may be nil (wall clock); it is only used for
// rate-limit window alignment.
func NewValkeyEphemeral(client valkey.Client, now func() int64) *ValkeyEphemeral {
	if now == nil {
		now = func() int64 { return time.Now().Unix() }
	}
	return &ValkeyEphemeral{client: client, now: now}
}

// NewValkeyClient dials a single-node Valkey (the plan pins single-node
// mode, no cluster) and returns the client for NewValkeyEphemeral.
func NewValkeyClient(addr string) (valkey.Client, error) {
	return valkey.NewClient(valkey.ClientOption{InitAddress: []string{addr}})
}

var _ EphemeralStore = (*ValkeyEphemeral)(nil)

const sessionFieldSep = "\x1f"

func (v *ValkeyEphemeral) CreateSession(ctx context.Context, subject, plane string, ttlSeconds int64) (string, error) {
	id, err := opaqueID()
	if err != nil {
		return "", err
	}
	value := strings.Join([]string{subject, plane, strconv.FormatInt(ttlSeconds, 10)}, sessionFieldSep)
	cmd := v.client.B().Set().Key("wpi:sess:" + id).Value(value).ExSeconds(ttlSeconds).Build()
	return id, v.client.Do(ctx, cmd).Error()
}

func (v *ValkeyEphemeral) ResolveSession(ctx context.Context, id string) (*Session, bool, error) {
	key := "wpi:sess:" + id
	raw, err := v.client.Do(ctx, v.client.B().Get().Key(key).Build()).ToString()
	if err != nil {
		if valkey.IsValkeyNil(err) {
			return nil, false, nil
		}
		return nil, false, err
	}
	parts := strings.Split(raw, sessionFieldSep)
	if len(parts) != 3 {
		return nil, false, nil // foreign/corrupt value: treat as absent
	}
	ttl, perr := strconv.ParseInt(parts[2], 10, 64)
	if perr != nil {
		return nil, false, nil
	}
	// Sliding expiry: a successful resolve renews the full TTL.
	if err := v.client.Do(ctx, v.client.B().Expire().Key(key).Seconds(ttl).Build()).Error(); err != nil {
		return nil, false, err
	}
	return &Session{ID: id, Subject: parts[0], Plane: parts[1], ExpiresAt: v.now() + ttl}, true, nil
}

func (v *ValkeyEphemeral) RevokeSession(ctx context.Context, id string) error {
	return v.client.Do(ctx, v.client.B().Del().Key("wpi:sess:"+id).Build()).Error()
}

func (v *ValkeyEphemeral) HitRateLimit(ctx context.Context, key string, limit, windowSeconds int64) (int64, bool, error) {
	now := v.now()
	start := now - (now % windowSeconds)
	rkey := "wpi:rl:" + key + ":" + strconv.FormatInt(start, 10)
	count, err := v.client.Do(ctx, v.client.B().Incr().Key(rkey).Build()).ToInt64()
	if err != nil {
		return 0, false, err
	}
	if count == 1 {
		if err := v.client.Do(ctx, v.client.B().Expire().Key(rkey).Seconds(windowSeconds).Build()).Error(); err != nil {
			return 0, false, err
		}
	}
	return count, count <= limit, nil
}

func (v *ValkeyEphemeral) IssueOneTime(ctx context.Context, payload string, ttlSeconds int64) (string, error) {
	tok, err := opaqueID()
	if err != nil {
		return "", err
	}
	cmd := v.client.B().Set().Key("wpi:ott:" + tok).Value(payload).ExSeconds(ttlSeconds).Build()
	return tok, v.client.Do(ctx, cmd).Error()
}

func (v *ValkeyEphemeral) ConsumeOneTime(ctx context.Context, tok string) (string, bool, error) {
	raw, err := v.client.Do(ctx, v.client.B().Getdel().Key("wpi:ott:"+tok).Build()).ToString()
	if err != nil {
		if valkey.IsValkeyNil(err) {
			return "", false, nil
		}
		return "", false, err
	}
	return raw, true, nil
}
