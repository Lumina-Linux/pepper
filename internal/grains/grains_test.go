package grains

import (
	"testing"
)

func TestParseOSRelease(t *testing.T) {
	debian := `
PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"
NAME="Debian GNU/Linux"
VERSION_ID="12"
ID=debian
`
	osID, ver, full, fam := ParseOSRelease(debian)
	if osID != "debian" || ver != "12" || fam != "Debian" || full != "Debian GNU/Linux 12 (bookworm)" {
		t.Fatalf("unexpected Debian parse: id=%q ver=%q full=%q fam=%q", osID, ver, full, fam)
	}

	ubuntu := `
NAME="Ubuntu"
VERSION_ID="24.04"
ID=ubuntu
ID_LIKE=debian
`
	osID, ver, _, fam = ParseOSRelease(ubuntu)
	if osID != "ubuntu" || ver != "24.04" || fam != "Debian" {
		t.Fatalf("unexpected Ubuntu parse: id=%q ver=%q fam=%q", osID, ver, fam)
	}

	arch := `
NAME="Arch Linux"
ID=arch
`
	osID, _, _, fam = ParseOSRelease(arch)
	if osID != "arch" || fam != "Arch" {
		t.Fatalf("unexpected Arch parse: id=%q fam=%q", osID, fam)
	}
}

func TestCollectAndCustomGrains(t *testing.T) {
	g := Collect("web-01", "1.1.0", map[string]any{
		"id":   "should-not-override",
		"role": "frontend",
		"rack": "homelab-1",
	})

	if g["id"] != "web-01" {
		t.Fatalf("custom grain must not override id, got %v", g["id"])
	}
	if g["role"] != "frontend" || g["rack"] != "homelab-1" {
		t.Fatalf("expected custom grains to be merged, got %v", g)
	}
	if g["pepper_version"] != "1.1.0" {
		t.Fatalf("expected pepper_version=1.1.0, got %v", g["pepper_version"])
	}
}

func TestGrainGetAndMatch(t *testing.T) {
	g := map[string]any{
		"os":        "debian",
		"os_family": "Debian",
		"arch":      "amd64",
		"ipv4":      []any{"192.168.0.10", "10.0.0.5"},
		"nested": map[string]any{
			"tier": "prod",
		},
	}

	if v, ok := Get(g, "nested.tier"); !ok || v != "prod" {
		t.Fatalf("expected nested.tier=prod, got %v (%v)", v, ok)
	}

	if !Match(g, "G@os:debian") {
		t.Fatal("expected G@os:debian to match")
	}
	if !Match(g, "os_family:debian") {
		t.Fatal("expected case-insensitive os_family:debian to match")
	}
	if !Match(g, "G@ipv4:192.168.0.*") {
		t.Fatal("expected glob match on ipv4 slice")
	}
	if !Match(g, "G@nested.tier:prod") {
		t.Fatal("expected nested grain match")
	}
	if Match(g, "G@os:alpine") {
		t.Fatal("expected G@os:alpine NOT to match")
	}
}
