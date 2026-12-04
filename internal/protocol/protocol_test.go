package protocol

import "testing"

func TestValidateMinionID(t *testing.T) {
	valid := []string{"web-01", "infra", "db_prod.internal", "node123"}
	for _, id := range valid {
		if got := ValidateMinionID(id); got != id {
			t.Errorf("ValidateMinionID(%q) = %q, want %q", id, got, id)
		}
	}

	invalid := []string{
		"",
		"   ",
		"master",
		"*",
		"@webservers",
		"../etc/passwd",
		"../../web-01",
		"web/01",
		`web\01`,
		"web|admin",
		"web,other",
		"web\nREGISTER:evil",
		"-leading-dash",
		".hidden",
		"a..b",
	}
	for _, id := range invalid {
		if got := ValidateMinionID(id); got != "" {
			t.Errorf("ValidateMinionID(%q) = %q, want empty string", id, got)
		}
	}
}

func TestValidateGroupName(t *testing.T) {
	if got := ValidateGroupName("webservers"); got != "webservers" {
		t.Fatalf("expected webservers, got %q", got)
	}
	if got := ValidateGroupName("../certs/ca"); got != "" {
		t.Fatalf("expected path traversal group to be rejected, got %q", got)
	}
	if got := ValidateGroupName("@webservers"); got != "" {
		t.Fatalf("expected @-prefixed group to be rejected, got %q", got)
	}
}

func TestMatchesWatch(t *testing.T) {
	changes := map[string]string{
		"/etc/nginx/conf.d/app.conf": "updated",
		"/etc/special,name.conf":     "updated",
	}

	// Multiple files in step.Watch (second file matches)
	stepMulti := StateStep{
		Function: "service.running",
		Watch:    []string{"/etc/nginx/nginx.conf", "/etc/nginx/conf.d/app.conf"},
	}
	if !MatchesWatch(stepMulti, changes) {
		t.Fatal("expected multi-file Watch to match changed second file")
	}

	// Filename containing a comma preserved via step.Watch
	stepComma := StateStep{
		Function: "service.running",
		Watch:    []string{"/etc/special,name.conf"},
	}
	if !MatchesWatch(stepComma, changes) {
		t.Fatal("expected Watch with comma in filename to match")
	}

	// Legacy comma-separated Args["watch"]
	stepLegacy := StateStep{
		Function: "service.running",
		Args:     map[string]string{"watch": "/etc/other.conf, /etc/nginx/conf.d/app.conf"},
	}
	if !MatchesWatch(stepLegacy, changes) {
		t.Fatal("expected legacy comma-separated watch arg to match")
	}

	// Unrelated watched files must not match
	stepNone := StateStep{
		Function: "service.running",
		Watch:    []string{"/etc/nginx/nginx.conf", "/etc/unrelated.conf"},
	}
	if MatchesWatch(stepNone, changes) {
		t.Fatal("expected no match when none of the watched files changed")
	}
}
