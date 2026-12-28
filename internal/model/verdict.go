package model

import "cmp"

// Verdict says how much of a host a run actually tested.
//
// A count of findings cannot say it. Zero findings is the same number whether
// every payload was judged by the application or none ever reached it.
type Verdict string

const (
	// VerdictUntested means no payload got an answer from the application.
	VerdictUntested Verdict = "untested"
	// VerdictPartlyTested means some payloads were answered and some urls or
	// payloads were not.
	VerdictPartlyTested Verdict = "partly tested"
	// VerdictTested means every url was attacked and every payload answered.
	VerdictTested Verdict = "tested"
)

// HostCoverage is what one run did to one host.
type HostCoverage struct {
	Host    string  `json:"host"`
	Verdict Verdict `json:"verdict"`
	// URLs is how many sources on this host the run was given. The URLs*
	// counts below split that number by how each one ended.
	URLs            int `json:"urls"`
	URLsAttacked    int `json:"urls_attacked"`
	URLsBlocked     int `json:"urls_blocked"`
	URLsNeedSession int `json:"urls_need_session"`
	URLsUnanswered  int `json:"urls_unanswered"`
	// URLsUnfinished were never reached, or were cut off part way, because
	// the run stopped first.
	URLsUnfinished int `json:"urls_unfinished"`
	// Params is how many parameters were attacked. Zero on a tested host
	// means only path and header payloads had anything to aim at.
	Params int `json:"params"`
	// ProbesAnswered reached the application. ProbesRefused got a block page
	// or a 403, and ProbesUnanswered got nothing usable.
	ProbesAnswered   int `json:"probes_answered"`
	ProbesRefused    int `json:"probes_refused"`
	ProbesUnanswered int `json:"probes_unanswered"`
	// ProbesNotSent were held back because the host was being left alone.
	ProbesNotSent int `json:"probes_not_sent"`
	// StoppedBy says why the host was left alone, empty when it was not.
	StoppedBy string `json:"stopped_by,omitempty"`
}

// Judge derives the verdict from the counts.
func (h HostCoverage) Judge() Verdict {
	if h.ProbesAnswered == 0 {
		return VerdictUntested
	}

	allURLsAttacked := h.URLsAttacked == h.URLs
	allProbesAnswered := h.ProbesRefused == 0 && h.ProbesUnanswered == 0 && h.ProbesNotSent == 0

	if allURLsAttacked && allProbesAnswered {
		return VerdictTested
	}

	return VerdictPartlyTested
}

// Add returns the combined counts of two runs over different URLs of the same
// host. The verdict has to be judged again.
func (h HostCoverage) Add(other HostCoverage) HostCoverage {
	h.URLs += other.URLs
	h.URLsAttacked += other.URLsAttacked
	h.URLsBlocked += other.URLsBlocked
	h.URLsNeedSession += other.URLsNeedSession
	h.URLsUnanswered += other.URLsUnanswered
	h.URLsUnfinished += other.URLsUnfinished
	h.Params += other.Params
	h.ProbesAnswered += other.ProbesAnswered
	h.ProbesRefused += other.ProbesRefused
	h.ProbesUnanswered += other.ProbesUnanswered
	h.ProbesNotSent += other.ProbesNotSent
	h.StoppedBy = cmp.Or(h.StoppedBy, other.StoppedBy)

	return h
}
