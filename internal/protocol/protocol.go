package protocol

import (
	"regexp"
	"strings"
)

// CommandRequest is the wire payload sent from CLI -> Master -> Minion.
type CommandRequest struct {
	Target   string            `json:"target"`
	Function string            `json:"function"`
	Arg      string            `json:"arg,omitempty"`
	Args     map[string]string `json:"args,omitempty"`
}

// CommandResponse is the wire payload returned from Minion -> Master -> CLI.
type CommandResponse struct {
	MinionID string            `json:"minion_id"`
	Output   string            `json:"output,omitempty"`
	Changes  map[string]string `json:"changes,omitempty"`
	Error    string            `json:"error,omitempty"`
}

// StateStep represents a single rendered module invocation in a state plan.
type StateStep struct {
	Function string            `json:"function"`
	Arg      string            `json:"arg,omitempty"`
	Args     map[string]string `json:"args,omitempty"`
	Watch    []string          `json:"watch,omitempty"`
}

// MatchesWatch reports whether any target listed in step.Watch (or legacy step.Args["watch"])
// is present in combinedChanges.
func MatchesWatch(step StateStep, combinedChanges map[string]string) bool {
	if len(combinedChanges) == 0 {
		return false
	}
	for _, target := range step.Watch {
		if t := strings.TrimSpace(target); t != "" {
			if _, changed := combinedChanges[t]; changed {
				return true
			}
		}
	}
	if rawWatch := strings.TrimSpace(step.Args["watch"]); rawWatch != "" {
		// Exact lookup first so filenames containing commas still match.
		if _, changed := combinedChanges[rawWatch]; changed {
			return true
		}
		// Fallback for comma-separated inline lists or legacy serialized plans.
		for _, part := range strings.Split(rawWatch, ",") {
			if t := strings.TrimSpace(part); t != "" {
				if _, changed := combinedChanges[t]; changed {
					return true
				}
			}
		}
	}
	return false
}

// PlanFetchResponse is returned by the Master in response to a FETCH_PLAN request.
type PlanFetchResponse struct {
	Steps []StateStep `json:"steps,omitempty"`
	Error string      `json:"error,omitempty"`
}

// EnrollResponse is returned by the Master's HTTP CSR enrollment endpoint.
type EnrollResponse struct {
	CA   string `json:"ca"`
	Cert string `json:"cert"`
}

var validIDPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)

// ValidateMinionID checks that a minion ID is safe for filenames, targeting,
// certificates, and line-based protocol framing.
func ValidateMinionID(id string) string {
	trimmed := strings.TrimSpace(id)
	if trimmed == "" || trimmed == "master" || strings.Contains(trimmed, "..") {
		return ""
	}
	if !validIDPattern.MatchString(trimmed) {
		return ""
	}
	return trimmed
}

// ValidateGroupName checks that a group name is safe for pillar filenames and targeting.
func ValidateGroupName(name string) string {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" || strings.Contains(trimmed, "..") {
		return ""
	}
	if !validIDPattern.MatchString(trimmed) {
		return ""
	}
	return trimmed
}
