package etcd

// Reproduction & verification test for GHSA-93mf-426m-g6x9
//
// Vulnerability (now fixed): The TTL() function previously converted
// mvccpb.KeyValue.Lease (int64) directly to uint32 without bounds checking:
//
//     etcdTTL := uint32(kv.Lease)
//
// Fix: Lease values that are negative or exceed math.MaxUint32 are now
// treated as 0 (invalid), causing the function to fall back to the
// service TTL or the default TTL (300s).
//
// Before/after reproduction:
//   - Lease = 0x1_0000_0001 (4294967297): before → TTL 1 (overflow); after → TTL 300 (default)
//   - Lease = -1:                          before → TTL 4294967295 (wrap); after → TTL 3600 (serv.TTL)
//   - Lease = 2^40:                        before → TTL 0 (truncation);    after → TTL 300 (default)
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
		name    string
		lease   int64
		servTTL uint32
		want    uint32
	}{
		{
			name:    "normal lease value (fits in uint32)",
			lease:   3600,
			servTTL: 0,
			want:    3600,
		},
		{
			name:    "lease exceeds uint32 max — clamped to 0, returns default TTL",
			lease:   int64(math.MaxUint32) + 2, // 4294967297
			servTTL: 0,
			want:    300, // default TTL
		},
		{
			name:    "lease exceeds uint32 max with servTTL — returns servTTL",
			lease:   int64(math.MaxUint32) + 1 + 300, // 4294967596
			servTTL: 7200,
			want:    7200, // serv.TTL since lease is out of range
		},
		{
			name:    "negative lease — clamped to 0, returns servTTL",
			lease:   -1,
			servTTL: 3600,
			want:    3600,
		},
		{
			name:    "large positive lease truncation — returns default TTL",
			lease:   int64(1) << 40, // 1099511627776
			servTTL: 0,
			want:    300, // default TTL
		},
		{
			name:    "lease just above uint32 max — returns servTTL",
			lease:   int64(math.MaxUint32) + 1, // 4294967296
			servTTL: 600,
			want:    600,
		},
		{
			name:    "zero lease and zero servTTL — returns default TTL",
			lease:   0,
			servTTL: 0,
			want:    300,
		},
		{
			name:    "zero lease with servTTL — returns servTTL",
			lease:   0,
			servTTL: 1800,
			want:    1800,
		},
		{
			name:    "negative large lease — clamped to 0, returns default TTL",
			lease:   math.MinInt64,
			servTTL: 0,
			want:    300,
		},
		{
			name:    "max uint32 lease — valid, returns as-is",
			lease:   int64(math.MaxUint32),
			servTTL: 0,
			want:    math.MaxUint32,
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

			rawCast := uint32(tc.lease)
			t.Logf("Lease (int64): %d  →  raw uint32 cast: %d  →  TTL returned: %d", tc.lease, rawCast, got)

			if got != tc.want {
				t.Errorf("TTL() = %d, want %d", got, tc.want)
			}
		})
	}
}

// TestTTLOverflowDirectCast demonstrates the unsafe raw uint32 cast in isolation.
// These values show what would happen WITHOUT the bounds check.
func TestTTLOverflowDirectCast(t *testing.T) {
	testCases := []struct {
		lease    int64
		expected uint32 // what uint32(lease) produces (the bug)
	}{
		{lease: 4294967297, expected: 1},              // 2^32 + 1
		{lease: 4294967296, expected: 0},              // 2^32
		{lease: 8589934592, expected: 0},              // 2^33
		{lease: -1, expected: math.MaxUint32},         // wraps to max
		{lease: -100, expected: math.MaxUint32 - 99},
	}

	for _, tc := range testCases {
		got := uint32(tc.lease)
		if got != tc.expected {
			t.Errorf("uint32(%d) = %d, want %d", tc.lease, got, tc.expected)
		}
		t.Logf("uint32(int64(%d)) = %d — demonstrates silent truncation (fixed in TTL())",
			tc.lease, got)
	}
}
