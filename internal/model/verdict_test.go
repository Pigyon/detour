package model_test

import (
	"testing"

	"github.com/nedlir/detour/internal/model"
	"github.com/stretchr/testify/assert"
)

func TestHostCoverageJudge(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		host     model.HostCoverage
		expected model.Verdict
	}{
		{"zero value", model.HostCoverage{}, model.VerdictUntested},
		{"all answered", model.HostCoverage{URLs: 2, URLsAttacked: 2, ProbesAnswered: 9}, model.VerdictTested},
		{"one probe refused", model.HostCoverage{URLs: 1, URLsAttacked: 1, ProbesAnswered: 9, ProbesRefused: 1}, model.VerdictPartlyTested},
		{"one probe unanswered", model.HostCoverage{URLs: 1, URLsAttacked: 1, ProbesAnswered: 9, ProbesUnanswered: 1}, model.VerdictPartlyTested},
		{"one url missing", model.HostCoverage{URLs: 2, URLsAttacked: 1, ProbesAnswered: 9}, model.VerdictPartlyTested},
		{"attacked but only refused", model.HostCoverage{URLs: 1, URLsAttacked: 1, ProbesRefused: 9}, model.VerdictUntested},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tt.expected, tt.host.Judge())
		})
	}
}
