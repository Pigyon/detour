package browser

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/chromedp/cdproto/fetch"
	"github.com/chromedp/cdproto/network"
)

// maxBodyBytes is the largest declared body worth asking the browser for. It
// hands a body over whole or not at all.
const maxBodyBytes = 8 << 20

var errBodyTooLarge = errors.New("browser: body too large to read")

// outcome is how one navigation ended.
type outcome struct {
	status  int
	header  http.Header
	body    []byte
	bodyErr error
	err     error
}

func (o outcome) response(req *http.Request) (*http.Response, error) {
	if o.err != nil {
		return nil, o.err
	}

	var body io.Reader = bytes.NewReader(o.body)
	if o.bodyErr != nil {
		body = failingReader{err: o.bodyErr}
	}

	return &http.Response{
		Status:        strconv.Itoa(o.status) + " " + http.StatusText(o.status),
		StatusCode:    o.status,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        o.header,
		Body:          io.NopCloser(body),
		ContentLength: -1,
		Request:       req,
	}, nil
}

// failingReader is a body that could not be read. The caller has to learn
// that, or a destination it never saw would count as absent.
type failingReader struct{ err error }

func (r failingReader) Read([]byte) (int, error) { return 0, r.err }

// exchange is the navigation in progress.
type exchange struct {
	headers http.Header
	id      network.RequestID
	done    chan outcome
}

// navigation tracks which navigation the browser's events belong to.
type navigation struct {
	mu      sync.Mutex
	current *exchange
	last    network.RequestID
}

func (n *navigation) begin(headers http.Header) *exchange {
	n.mu.Lock()
	defer n.mu.Unlock()

	n.current = &exchange{headers: headers, done: make(chan outcome, 1)}

	return n.current
}

func (n *navigation) end() {
	n.mu.Lock()
	defer n.mu.Unlock()

	if n.current != nil && n.current.id != "" {
		n.last = n.current.id
	}

	n.current = nil
}

// claim returns the exchange an event belongs to, or nil for a late event of a
// navigation that was given up on and for anything that is not a navigation.
func (n *navigation) claim(e *fetch.EventRequestPaused) *exchange {
	n.mu.Lock()
	defer n.mu.Unlock()

	if n.current == nil || e.ResourceType != network.ResourceTypeDocument {
		return nil
	}

	if n.current.id == "" && e.NetworkID != n.last {
		n.current.id = e.NetworkID
	}

	if n.current.id != e.NetworkID {
		return nil
	}

	return n.current
}

// deliver hands over the outcome. Only the first one counts.
func (ex *exchange) deliver(o outcome) {
	select {
	case ex.done <- o:
	default:
	}
}

// onEvent answers every request the tab wants to make. It must not block, and
// a paused request nobody answers hangs the tab.
func (t *Transport) onEvent(ev any) {
	e, ok := ev.(*fetch.EventRequestPaused)
	if !ok || e.Request == nil {
		return
	}

	ex := t.nav.claim(e)

	go func() {
		switch {
		case ex == nil:
			t.drop(e)
		case e.ResponseStatusCode == 0 && e.ResponseErrorReason == "":
			t.onRequest(e, ex)
		default:
			t.onResponse(e, ex)
		}
	}()
}

func (t *Transport) drop(e *fetch.EventRequestPaused) {
	_ = fetch.FailRequest(e.RequestID, network.ErrorReasonAborted).Do(t.executor())
}

// onRequest lets a navigation out, once more past the scope guard: the browser
// may have moved it to another URL on its own.
func (t *Transport) onRequest(e *fetch.EventRequestPaused, ex *exchange) {
	if err := t.guard.CheckURL(e.Request.URL); err != nil {
		ex.deliver(outcome{err: fmt.Errorf("browser: %w", err)})
		t.drop(e)

		return
	}

	// Asked for on every request: leaving it out turns the capture off.
	params := fetch.ContinueRequest(e.RequestID).WithInterceptResponse(true)
	if len(ex.headers) > 0 {
		params = params.WithHeaders(mergeHeaders(e.Request.Headers, ex.headers))
	}

	if err := params.Do(t.executor()); err != nil {
		ex.deliver(outcome{err: fmt.Errorf("browser: sending request: %w", err)})
	}
}

// onResponse reads the answer and drops the navigation, before the browser can
// follow a redirect or build the page.
func (t *Transport) onResponse(e *fetch.EventRequestPaused, ex *exchange) {
	if e.ResponseErrorReason == network.ErrorReasonFailed {
		// The event does not say what failed. Letting it fail makes the
		// navigation itself report that.
		_ = fetch.ContinueRequest(e.RequestID).Do(t.executor())

		return
	}

	if e.ResponseErrorReason != "" {
		ex.deliver(outcome{err: networkError(e.ResponseErrorReason, e.Request.URL)})
		t.drop(e)

		return
	}

	got := outcome{status: int(e.ResponseStatusCode), header: http.Header{}}
	for _, h := range e.ResponseHeaders {
		got.header.Add(h.Name, h.Value)
	}

	// The browser's own upgrade to https is dressed up as a redirect. The
	// target never sent it, so it is let through to the request that is.
	if isInternalRedirect(got) {
		if err := fetch.ContinueRequest(e.RequestID).WithInterceptResponse(true).Do(t.executor()); err != nil {
			ex.deliver(outcome{err: fmt.Errorf("browser: following its own upgrade: %w", err)})
		}

		return
	}

	switch {
	case !hasReadableBody(got):
	case declaredLength(got.header) > maxBodyBytes:
		got.bodyErr = errBodyTooLarge
	default:
		got.body, got.bodyErr = fetch.GetResponseBody(e.RequestID).Do(t.executor())
	}

	// The browser hands the body over decoded.
	got.header.Del("Content-Encoding")
	got.header.Del("Content-Length")

	ex.deliver(got)
	t.drop(e)
}

func isInternalRedirect(o outcome) bool {
	return isRedirect(o) && o.header.Get("Non-Authoritative-Reason") != ""
}

func isRedirect(o outcome) bool {
	switch o.status {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return o.header.Get("Location") != ""
	default:
		return false
	}
}

// hasReadableBody leaves out what the browser cannot give and what no
// destination is ever read from.
func hasReadableBody(o outcome) bool {
	if isRedirect(o) || o.status == http.StatusNoContent || o.status == http.StatusNotModified {
		return false
	}

	kind := strings.ToLower(o.header.Get("Content-Type"))

	return !slices.ContainsFunc([]string{"image/", "video/", "audio/", "font/", "application/zip", "application/pdf"},
		func(prefix string) bool { return strings.HasPrefix(kind, prefix) })
}

func declaredLength(h http.Header) int {
	n, err := strconv.Atoi(h.Get("Content-Length"))
	if err != nil {
		return 0
	}

	return n
}

// mergeHeaders lays the operator's and the probe's headers over the ones the
// browser was about to send.
func mergeHeaders(own network.Headers, extra http.Header) []*fetch.HeaderEntry {
	out := []*fetch.HeaderEntry{}

	for name, value := range own {
		if _, replaced := extra[http.CanonicalHeaderKey(name)]; replaced {
			continue
		}

		if text, ok := value.(string); ok {
			out = append(out, &fetch.HeaderEntry{Name: name, Value: text})
		}
	}

	for name, values := range extra {
		for _, value := range values {
			out = append(out, &fetch.HeaderEntry{Name: name, Value: value})
		}
	}

	return out
}

// networkError maps the browser's reason to the error detour's own transport
// would return, so the client retries and gives up on the same things.
func networkError(reason network.ErrorReason, target string) error {
	switch reason { //nolint:exhaustive // Every other reason is reported by name.
	case network.ErrorReasonConnectionRefused:
		return fmt.Errorf("browser: %w", syscall.ECONNREFUSED)
	case network.ErrorReasonNameNotResolved:
		return fmt.Errorf("browser: %w", &net.DNSError{Err: "no such host", Name: target, IsNotFound: true})
	case network.ErrorReasonAddressUnreachable:
		return fmt.Errorf("browser: %w", syscall.EHOSTUNREACH)
	default:
		return fmt.Errorf("browser: %s", reason)
	}
}
