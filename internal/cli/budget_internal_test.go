package cli

import (
	"testing"

	"github.com/nedlir/detour/internal/config"
	"github.com/nedlir/detour/internal/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAttackBudgetSpent(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		expand   string
		used     int
		expected bool
	}{
		{"no rounds never runs out", "", 0, false},
		{"rounds left", "1m,2m", 1, false},
		{"every round used", "1m,2m", 2, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			b, err := newAttackBudget(config.Config{BudgetExpand: tt.expand})
			require.NoError(t, err)

			b.left = b.left[tt.used:]
			assert.Equal(t, tt.expected, b.spent())
		})
	}

	_, err := newAttackBudget(config.Config{BudgetExpand: "soon"})
	require.Error(t, err)
}

func TestWithout(t *testing.T) {
	t.Parallel()

	assert.Equal(t, []string{"b", "d"}, without([]string{"a", "b", "c", "d"}, []string{"c", "a"}))
	assert.Empty(t, without([]string{"a"}, []string{"a"}))
}

// TestMergeFindings keeps every finding that differs in any way a reader could
// care about, and drops only the exact repeat.
func TestMergeFindings(t *testing.T) {
	t.Parallel()

	finding := func(technique, probe string) model.Finding {
		f := model.NewFinding()
		f.TechniqueID = technique
		f.ProbeURL = probe

		return f
	}

	first := []model.Finding{finding("OR-A01", "https://a.test/1"), finding("OR-A01", "https://a.test/1")}
	later := []model.Finding{
		finding("OR-A01", "https://a.test/1"),
		finding("OR-A02", "https://a.test/1"),
		finding("OR-A01", "https://a.test/2"),
	}

	assert.Equal(t, append(first, later[1], later[2]), mergeFindings(first, later))
}
