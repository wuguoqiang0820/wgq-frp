package store

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestStoreEncryptAndPersist(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	sec, err := st.Encrypt("super-secret-token")
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if !strings.HasPrefix(string(sec), secretPrefix) {
		t.Fatalf("expected encrypted prefix, got %q", sec)
	}
	if strings.Contains(string(sec), "super-secret") {
		t.Fatalf("plaintext leaked in ciphertext")
	}

	plain, err := st.Decrypt(sec)
	if err != nil || plain != "super-secret-token" {
		t.Fatalf("Decrypt = (%q, %v)", plain, err)
	}

	// Persist node and reopen store from disk.
	err = st.Update(func(s *State) error {
		s.Nodes = append(s.Nodes, &Node{
			ID:    NewID("node"),
			Name:  "vps-1",
			Host:  "1.2.3.4",
			Token: sec,
		})
		return nil
	})
	if err != nil {
		t.Fatalf("Update: %v", err)
	}

	raw, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatalf("read state.json: %v", err)
	}
	if strings.Contains(string(raw), "super-secret-token") {
		t.Fatalf("plaintext token appeared in state.json")
	}

	st2, err := Open(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	var got string
	if err := st2.Read(func(s *State) error {
		if len(s.Nodes) != 1 {
			t.Fatalf("expected 1 node, got %d", len(s.Nodes))
		}
		var err error
		got, err = st2.Decrypt(s.Nodes[0].Token)
		return err
	}); err != nil {
		t.Fatalf("Read: %v", err)
	}
	if got != "super-secret-token" {
		t.Fatalf("got %q after reopen", got)
	}
}

func TestDashboardURLIPv6(t *testing.T) {
	cases := []struct {
		n    Node
		want string
	}{
		{Node{Host: "1.2.3.4", DashboardPort: 7500}, "http://1.2.3.4:7500"},
		{Node{Host: "::1", DashboardPort: 7500}, "http://[::1]:7500"},
		{Node{Host: "2001:db8::1", DashboardPort: 8443, DashboardTLS: true}, "https://[2001:db8::1]:8443"},
	}
	for _, tc := range cases {
		if got := tc.n.DashboardURL(); got != tc.want {
			t.Errorf("DashboardURL(%+v) = %q, want %q", tc.n, got, tc.want)
		}
	}
}

func TestConcurrentOpenMasterKey(t *testing.T) {
	dir := t.TempDir()
	const n = 12
	stores := make([]*Store, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func(idx int) {
			defer wg.Done()
			stores[idx], errs[idx] = Open(dir)
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("Open[%d] failed: %v", i, err)
		}
	}
	sec, err := stores[0].Encrypt("shared-secret")
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	for i := 1; i < n; i++ {
		plain, err := stores[i].Decrypt(sec)
		if err != nil || plain != "shared-secret" {
			t.Fatalf("stores[%d].Decrypt = (%q, %v), want shared-secret", i, plain, err)
		}
	}
}
