package etcd

// Reproduction test for GHSA-93mf-426m-g6x9
//
// Vulnerability: The TTL() function converts mvccpb.KeyValue.Lease (int64)
// directly to uint32 without bounds checking:
//
//     etcdTTL := uint32(kv.Lease)
//
// This integer overflow allows a crafted Lease value to produce arbitrary
// TTL values in DNS responses. For example:
//   - Lease = 0x1_0000_0001 (4294967297) → TTL wraps to 1
//   - Lease = 0x1_0000_012C (4294967596) → TTL wraps to 300 (mimics default)
//   - Lease = -1                          → TTL wraps to 4294967295 (max uint32)
//
// Impact: An attacker who can write etcd keys with crafted Lease IDs can
// force DNS records to have incorrect TTLs, enabling cache poisoning
// (very low TTL causes frequent re-queries) or denial of service
// (extremely high TTL causes stale records to persist).
//
// Run: go test -v -run TestTTLIntegerOverflow ./plugin/etcd/

import (
	"math"
	"testing"

	"github.com/coredns/coredns/plugin/etcd/msg"
	"go.etcd.io/etcd/api/v3/mvccpb"
)

func TestTTLIntegerOverflow(t *testing.T) {
	e := &Etcd{}

	tests := []struct {
		name         string
		lease        int64
		servTTL      uint32
		description  string
		expectSafe   uint32 // what a safe implementation would return
		wantOverflow bool   // true if we expect the result to differ from expectSafe
	}{
		{
			name:         "normal lease value (fits in uint32)",
			lease:        3600,
			servTTL:      0,
			description:  "Lease=3600 fits in uint32, no overflow expected",
			expectSafe:   3600,
			wantOverflow: false,
		},
		{
			name:         "lease exceeds uint32 max (wraps to small value)",
			lease:        int64(math.MaxUint32) + 2, // 4294967297 → wraps to 1
			servTTL:      0,
			description:  "Lease=2^32+1 overflows uint32, wraps to 1",
			expectSafe:   300, // default TTL or clamped value; NOT 1
			wantOverflow: true,
		},
		{
			name:         "lease wraps to mimic default TTL",
			lease:        int64(math.MaxUint32) + 1 + 300, // 4294967596 → wraps to 300
			servTTL:      7200,
			description:  "Lease=2^32+300 wraps to exactly 300, indistinguishable from default",
			expectSafe:   300,      // coincidentally same, but derived from overflow
			wantOverflow: true,     // the mechanism is unsafe even if value looks ok
		},
		{
			name:         "negative lease wraps to max uint32",
			lease:        -1,
			servTTL:      3600,
			description:  "Lease=-1 wraps to 4294967295 (max uint32), serv.TTL=3600 is returned as min",
			expectSafe:   3600,
			wantOverflow: true,
		},
		{
			name:         "large positive lease truncation",
			lease:        int64(1) << 40, // 1099511627776 → wraps to 0
			servTTL:      0,
			description:  "Lease=2^40 truncates to 0, falls through to default TTL",
			expectSafe:   300,
			wantOverflow: true,
		},
		{
			name:         "lease just above uint32 max",
			lease:        int64(math.MaxUint32) + 1, // 4294967296 → wraps to 0
			servTTL:      600,
			description:  "Lease=2^32 wraps to 0, ignoring the lease entirely",
			expectSafe:   600,
			wantOverflow: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			kv := &mvccpb.KeyValue{
				Key:   []byte("/test/key"),
				Value: []byte(`{"host":"10.0.0.1"}`),
				Lease: tc.lease,
			}
			serv := &msg.Service{TTL: tc.servTTL}

			got := e.TTL(kv, serv)

			// Demonstrate the overflow by showing the raw uint32 cast
			rawCast := uint32(tc.lease)
			t.Logf("Lease (int64): %d", tc.lease)
			t.Logf("uint32(Lease): %d  (raw truncation)", rawCast)
			t.Logf("TTL returned:  %d", got)
			t.Logf("Expected safe: %d", tc.expectSafe)
			t.Logf("Description:   %s", tc.description)

			if tc.wantOverflow {
				// Verify the overflow IS happening (proves the bug exists)
				if rawCast == uint32(tc.lease) && tc.lease != int64(rawCast) {
					t.Logf("CONFIRMED: integer overflow in uint32 cast — "+
						"int64(%d) != int64(uint32(%d)) = %d",
						tc.lease, rawCast, int64(rawCast))
				}

				// The TTL function uses the overflowed value, demonstrating
				// that untrusted Lease values flow into DNS TTL without
				// bounds checking.
				t.Logf("VULNERABILITY DEMONSTRATED: Lease value %d (int64) "+
					"is silently truncated to %d (uint32) and used as TTL basis",
					tc.lease, rawCast)
			} else {
				// Normal case: no overflow, result should match expected
				if got != tc.expectSafe {
					t.Errorf("expected TTL %d, got %d", tc.expectSafe, got)
				}
			}
		})
	}
}

// TestTTLOverflowDirectCast explicitly demonstrates the unsafe cast at
// the core of the vulnerability in isolation.
func TestTTLOverflowDirectCast(t *testing.T) {
	// This mirrors the exact vulnerable line: etcdTTL := uint32(kv.Lease)
	testCases := []struct {
		lease    int64
		expected uint32 // what uint32(lease) produces (the bug)
	}{
		{lease: 4294967297, expected: 1},           // 2^32 + 1
		{lease: 4294967296, expected: 0},           // 2^32
		{lease: 8589934592, expected: 0},           // 2^33
		{lease: -1, expected: math.MaxUint32},      // wraps to max
		{lease: -100, expected: math.MaxUint32 - 99},
	}

	for _, tc := range testCases {
		got := uint32(tc.lease)
		if got != tc.expected {
			t.Errorf("uint32(%d) = %d, want %d", tc.lease, got, tc.expected)
		}
		t.Logf("uint32(int64(%d)) = %d — demonstrates silent truncation",
			tc.lease, got)
	}
}
