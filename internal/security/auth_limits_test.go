package security

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestBcryptSaturationAndRecovery(t *testing.T) {
	hash := fixtureHash(t, "fixture")
	users, err := ParseUsers([]byte(`{"alice":"` + hash + `"}`))
	if err != nil {
		t.Fatal(err)
	}
	failures := new(AuthFailures)
	ctx := RequestContext{Tree: testTree(t, t.TempDir()), RelPath: "file.txt", Users: users, AuthFailures: failures}
	request := func(username, password string) *http.Request {
		r := httptestRequest(t, username, password)
		r.RemoteAddr = "192.0.2.1:1234"
		return WithAuthCache(r)
	}
	cached := request("alice", "fixture")
	ctx.Req = cached
	if result := CheckAuth(&ctx); result != nil {
		t.Fatal(result)
	}

	// Reserve capacity directly so there is no timing dependency on slow
	// hashes or scheduling a particular number of concurrent clients.
	slots := cap(bcryptSlots)
	if slots < 2 || slots > 8 || len(bcryptSlots) != 0 {
		t.Fatalf("unexpected slot use %d/%d", len(bcryptSlots), slots)
	}
	for range slots {
		bcryptSlots <- struct{}{}
	}
	defer func() {
		for len(bcryptSlots) > 0 {
			<-bcryptSlots
		}
	}()
	unknown := request("unknown", "fixture")
	valid := request("alice", "fixture")
	for _, r := range []*http.Request{valid, unknown} {
		ctx.Req = r
		if result := CheckAuth(&ctx); result == nil || result.Status != 503 || result.RetryAfter != 1 || ctx.Authed {
			t.Fatalf("saturated verification: %+v", result)
		}
	}
	ctx.Req = request("", "")
	if result := CheckAuth(&ctx); result == nil || result.Status != http.StatusUnauthorized {
		t.Fatalf("missing credentials at capacity: %+v", result)
	}
	ctx.Req = cached
	if result := CheckAuth(&ctx); result != nil || !ctx.Authed {
		t.Fatalf("cached comparison consumed a slot: %+v", result)
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if match, err := checkPasswordHash(cached.WithContext(canceled), hash, "fixture"); match || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation: match=%t err=%v", match, err)
	}
	if len(failures.peers) != 0 || len(bcryptSlots) != slots {
		t.Fatal("busy responses, challenges or cancellation changed accounting")
	}

	<-bcryptSlots
	for _, r := range []*http.Request{unknown, request("alice", "wrong")} {
		ctx.Req = r
		if result := CheckAuth(&ctx); result == nil || result.Status != http.StatusUnauthorized {
			t.Fatalf("retry with invalid credentials returned %+v", result)
		}
	}
	ctx.Req = valid
	if result := CheckAuth(&ctx); result != nil || !ctx.Authed || len(bcryptSlots) != slots-1 {
		t.Fatalf("verification did not recover capacity: %+v, %d slots in use", result, len(bcryptSlots))
	}
	if len(failures.peers) != 1 || failures.recent.Front().Value.(*failingPeer).count != 2 {
		t.Fatal("wrong passwords and unknown users should charge the same peer")
	}
}

// Simulate a disconnect immediately after the last cancellation check has
// sampled Err, once a bcrypt slot has been acquired. A real-time deadline
// cannot reliably place cancellation inside such a short comparison.
type disconnectOnBcrypt struct {
	context.Context
	cancel context.CancelFunc
}

func (c disconnectOnBcrypt) Err() error {
	err := c.Context.Err()
	if len(bcryptSlots) > 0 {
		c.cancel()
	}
	return err
}

func TestBcryptCancellationAfterAdmission(t *testing.T) {
	hash := fixtureHash(t, "fixture")
	tree := testTree(t, t.TempDir())
	for _, tc := range []struct {
		user, password string
		failures       int
	}{{"alice", "fixture", 0}, {"alice", "wrong", 1}, {"unknown", "fixture", 1}} {
		ctx, cancel := context.WithCancel(t.Context())
		req := httptestRequest(t, tc.user, tc.password).WithContext(disconnectOnBcrypt{ctx, cancel})
		policy := RequestContext{Tree: tree, RelPath: "file.txt", Req: req, Username: "alice", PasswordHash: hash, AuthFailures: new(AuthFailures)}
		result := CheckAuth(&policy)
		disconnected := ctx.Err() == context.Canceled
		cancel()
		if !disconnected || result == nil || policy.Authed || len(bcryptSlots) != 0 || len(policy.AuthFailures.peers) != tc.failures {
			t.Fatalf("disconnect=%t result=%+v authed=%t slots=%d failures=%d, want %d",
				disconnected, result, policy.Authed, len(bcryptSlots), len(policy.AuthFailures.peers), tc.failures)
		}
	}
}

func TestAuthFailureWindowAndCooldown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var f AuthFailures
		ip := netip.MustParseAddr("2001:db8::1")
		for range maxAuthFailures - 1 {
			f.record(ip)
		}
		time.Sleep(authWindow)
		f.record(ip)
		if f.retryAfter(ip) != 0 {
			t.Fatal("expired failures counted toward cooldown")
		}
		var wg sync.WaitGroup
		for range maxAuthFailures {
			wg.Go(func() { f.record(ip) })
		}
		wg.Wait()
		if f.retryAfter(ip) != 5 || f.retryAfter(ip.Next()) != 0 {
			t.Fatal("cooldown did not apply only to the failing IP")
		}
		time.Sleep(authCooldown - time.Millisecond)
		f.record(ip) // A late completion cannot extend the cooldown.
		if f.retryAfter(ip) != 1 {
			t.Fatal("remaining retry interval did not round up to a second")
		}
		time.Sleep(time.Millisecond)
		if f.retryAfter(ip) != 0 || len(f.peers) != 0 || f.recent.Len() != 0 {
			t.Fatal("expired cooldown was retained")
		}
	})
}

func TestAuthFailureStateBounded(t *testing.T) {
	var f AuthFailures
	ip := netip.MustParseAddr("2001:db8::1")
	for range 2 * maxAuthPeers {
		f.record(ip)
		ip = ip.Next()
	}
	for range maxAuthFailures {
		f.record(ip)
	}
	if len(f.peers) != maxAuthPeers || f.recent.Len() != maxAuthPeers || f.retryAfter(ip) == 0 {
		t.Fatal("full registry must bound retained peers and throttle a new failing IP")
	}
}
