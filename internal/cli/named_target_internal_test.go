package cli

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestWithTargetPutsItFirst matters once a host has a request limit: the URL
// the operator typed must not be the one that is never reached.
func TestWithTargetPutsItFirst(t *testing.T) {
	t.Parallel()

	const (
		named = "https://app.test/go?url=%2F"
		other = "https://app.test/a?url=%2F"
	)

	tests := []struct {
		name       string
		urls       []string
		vendorOnly bool
		expected   []string
	}{
		{"missing", []string{other}, false, []string{named, other}},
		{"already selected", []string{other, named}, false, []string{named, other}},
		{"vendor only leaves the selection alone", []string{other}, true, []string{other}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tt.expected, withTarget(tt.urls, named, tt.vendorOnly))
		})
	}
}
