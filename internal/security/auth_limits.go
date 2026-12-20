package security

import (
	"container/list"
	"net/netip"
	"sync"
	"time"
)

const (
	maxAuthPeers    = 4096
	maxAuthFailures = 8
	authWindow      = 30 * time.Second
	authCooldown    = 5 * time.Second
)

// AuthFailures is shared by all streams handled by this server. Keep only
// the most recent failing peers. Addresses never include forwarded headers,
// port numbers or usernames.
type AuthFailures struct {
	mu     sync.Mutex
	peers  map[netip.Addr]*list.Element
	recent list.List
}

type failingPeer struct {
	ip    netip.Addr
	count int
	until time.Time // end of the counting window, or of the cooldown at maxAuthFailures
}

func (f *AuthFailures) retryAfter(ip netip.Addr) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	if e := f.peers[ip]; e != nil {
		peer := e.Value.(*failingPeer)
		if left := time.Until(peer.until); left <= 0 {
			f.recent.Remove(e)
			delete(f.peers, ip)
		} else if peer.count == maxAuthFailures {
			return int(1 + (left-1)/time.Second)
		}
	}
	return 0
}

func (f *AuthFailures) record(ip netip.Addr) {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := time.Now()
	e := f.peers[ip]
	if e == nil {
		if f.peers == nil {
			f.peers = make(map[netip.Addr]*list.Element)
		}
		if len(f.peers) == maxAuthPeers {
			old := f.recent.Back()
			delete(f.peers, old.Value.(*failingPeer).ip)
			f.recent.Remove(old)
		}
		e = f.recent.PushFront(&failingPeer{ip: ip})
		f.peers[ip] = e
	}
	peer := e.Value.(*failingPeer)
	if !now.Before(peer.until) {
		peer.count = 0
		peer.until = now.Add(authWindow)
	}
	if peer.count == maxAuthFailures {
		return // Concurrent comparisons cannot extend an active cooldown.
	}
	f.recent.MoveToFront(e)
	peer.count++
	if peer.count == maxAuthFailures {
		peer.until = now.Add(authCooldown)
	}
}
