// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package syncexec

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// The relay's limits. The public price server takes 50 questions in a request and 30 seconds for all of
// them, while Infracost sends up to 1,000 at once, so the relay passes on ten at a time, four requests at once.
const (
	relayBatchSize    = 10
	relayConcurrency  = 4
	relayTries        = 3 // the first and two more
	relayMaxBody      = 16 << 20
	relayMaxAnswer    = 8 << 20
	relayRetryBackoff = 250 * time.Millisecond
	// relayMaxQuestions is the most price questions of one estimate. A plan of thousands of resources asks a few
	// thousand; more is a loop or a misuse, and the estimate ends as errored.
	relayMaxQuestions  = 20000
	relayUpstreamLimit = 35 * time.Second
)

// CostRelay stands between Infracost and the price server, inside the container of a cost estimate. Infracost
// asks it for prices and it solves four things (cost-estimates.md, D2): the limit of 50 questions, the
// difference between a server error and "no price", the report of each run that must not leave, and the token of
// an own price server, which stays with the executor.
type CostRelay struct {
	upstream string
	token    string
	client   *http.Client
	backoff  time.Duration
	key      string
	// sem holds the requests to the price server of the whole relay, whatever the number of questions in flight.
	sem          chan struct{}
	maxQuestions int64
	asked        atomic.Int64

	mu  sync.Mutex
	err error
}

// NewCostRelay returns a relay for the price server at upstream. A non-empty token is sent to it as a bearer token.
// A nil client means a client with the time limit of the public server.
func NewCostRelay(upstream, token string, client *http.Client) *CostRelay {
	if client == nil {
		client = &http.Client{Timeout: relayUpstreamLimit}
	}
	// The relay asks the server it was given and no other: a redirect is an answer that is not an answer.
	own := *client
	own.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	var secret [16]byte
	_, _ = rand.Read(secret[:])
	return &CostRelay{
		upstream: strings.TrimSuffix(upstream, "/"), token: token, client: &own, backoff: relayRetryBackoff,
		key: hex.EncodeToString(secret[:]), sem: make(chan struct{}, relayConcurrency), maxQuestions: relayMaxQuestions,
	}
}

// Key is the secret of this relay's run. The pricing program is given it as its key and sends it with every request; the
// relay answers nobody else, so that another process on the host (the in-process driver shares the loopback address
// between jobs) cannot use the relay and the price server's token.
func (r *CostRelay) Key() string { return r.key }

func (r *CostRelay) authorized(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if subtle.ConstantTimeCompare([]byte(req.Header.Get("X-Api-Key")), []byte(r.key)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, req)
	})
}

// Err returns the first lasting failure of a price question, or nil. Infracost shows a question that the relay
// answered with an error as a resource without a price, so the executor must end the estimate as errored
// whenever Err is not nil, whatever the program says.
func (r *CostRelay) Err() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.err
}

func (r *CostRelay) fail(err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err == nil {
		r.err = err
	}
}

// Handler serves what Infracost sends. Only price questions go to the price server. The report of a run
// is answered here and dropped; every other request is refused.
func (r *CostRelay) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /graphql", r.graphql)
	mux.HandleFunc("POST /event", func(w http.ResponseWriter, req *http.Request) {
		_, _ = io.Copy(io.Discard, io.LimitReader(req.Body, relayMaxBody))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	})
	return r.authorized(mux)
}

// Serve listens on a loopback address chosen by the system and returns it, with a function that stops the relay.
func (r *CostRelay) Serve(ctx context.Context) (addr string, stop func(), err error) {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, fmt.Errorf("listening for price questions: %w", err)
	}
	srv := &http.Server{Handler: r.Handler(), ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	return ln.Addr().String(), func() {
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}, nil
}

const emptyOperation = `{"data":null,"errors":[{"message":"Must provide an operation.","locations":[]}]}`

func (r *CostRelay) graphql(w http.ResponseWriter, req *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, req.Body, relayMaxBody))
	if err != nil {
		// The program shows questions it got no answer to as resources without a price, so the estimate must end as errored.
		r.fail(errors.New("the price questions are too large or unreadable"))
		http.Error(w, "the questions are too large or unreadable", http.StatusBadRequest)
		return
	}
	var items []json.RawMessage
	if err := json.Unmarshal(body, &items); err != nil {
		r.fail(errors.New("the price questions are not a list"))
		http.Error(w, "the body is not a list of questions", http.StatusBadRequest)
		return
	}
	if r.asked.Add(int64(len(items))) > r.maxQuestions {
		r.fail(fmt.Errorf("the plan asks for more than %d prices", r.maxQuestions))
		http.Error(w, "too many price questions", http.StatusTooManyRequests)
		return
	}

	answers := make([]json.RawMessage, len(items))
	var send []int // the questions that go to the server
	for i, it := range items {
		var q struct {
			Query string `json:"query"`
		}
		if json.Unmarshal(it, &q) != nil || q.Query == "" {
			// The program starts with a question without text, to see whether the server is there. It is no price question.
			answers[i] = json.RawMessage(emptyOperation)
			continue
		}
		send = append(send, i)
	}

	ctx := req.Context()
	var wg sync.WaitGroup
	var firstErr error
	var errMu sync.Mutex
	for start := 0; start < len(send); start += relayBatchSize {
		idx := send[start:min(start+relayBatchSize, len(send))]
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := r.askBatch(ctx, items, answers, idx); err != nil {
				errMu.Lock()
				if firstErr == nil {
					firstErr = err
				}
				errMu.Unlock()
			}
		}()
	}
	wg.Wait()

	if firstErr != nil {
		r.fail(firstErr)
		http.Error(w, "the price server did not answer: "+firstErr.Error(), http.StatusBadGateway)
		return
	}
	out, err := json.Marshal(answers)
	if err != nil {
		http.Error(w, "encoding the answers", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(out)
}

// askBatch asks the questions at idx and puts each answer at its place. A question without a valid answer is
// asked again, alone with the others that failed, up to relayTries times in all.
func (r *CostRelay) askBatch(ctx context.Context, items, answers []json.RawMessage, idx []int) error {
	pending := idx
	var last error
	for try := 1; try <= relayTries && len(pending) > 0; try++ {
		if try > 1 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(r.backoff * time.Duration(try-1)):
			}
		}
		qs := make([]json.RawMessage, len(pending))
		for i, p := range pending {
			qs[i] = items[p]
		}
		got, err := r.post(ctx, qs)
		var still []int
		if err != nil {
			last = err
			still = pending
		} else {
			for i, p := range pending {
				if validAnswer(got[i]) {
					answers[p] = got[i]
				} else {
					last = errors.New("the price server answered a question with an error")
					still = append(still, p)
				}
			}
		}
		pending = still
	}
	if len(pending) > 0 {
		return fmt.Errorf("%d price questions failed %d times: %w", len(pending), relayTries, last)
	}
	return nil
}

func (r *CostRelay) post(ctx context.Context, qs []json.RawMessage) ([]json.RawMessage, error) {
	select {
	case r.sem <- struct{}{}:
		defer func() { <-r.sem }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	b, err := json.Marshal(qs)
	if err != nil {
		return nil, fmt.Errorf("encoding the questions: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.upstream+"/graphql", bytes.NewReader(b))
	if err != nil {
		return nil, fmt.Errorf("building the request to the price server: %w", err)
	}
	// Nothing of the program's request is passed on: no key, no trace id, no user agent of its own.
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "stackweaver-cost-relay")
	if r.token != "" {
		req.Header.Set("Authorization", "Bearer "+r.token)
	}
	res, err := r.client.Do(req) //nolint:gosec // G704: the price server is the address the operator configured
	if err != nil {
		// The text of a transport error holds the server's address, which can be an internal one and which the
		// reader of the estimate has no business with.
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, errors.New("the price server did not answer in time")
		}
		return nil, errors.New("the price server cannot be reached")
	}
	defer func() { _ = res.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(res.Body, relayMaxAnswer))
	if err != nil {
		return nil, errors.New("the price server's answer could not be read")
	}
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the price server answered status %d", res.StatusCode)
	}
	var got []json.RawMessage
	if err := json.Unmarshal(raw, &got); err != nil {
		return nil, errors.New("the price server answered something that is not a list of answers")
	}
	if len(got) != len(qs) {
		return nil, errors.New("the price server answered a different number of answers than questions")
	}
	return got, nil
}

// validAnswer reports whether an answer has data and no error. An answer with no products is valid: it is "no price".
func validAnswer(a json.RawMessage) bool {
	var v struct {
		Data   json.RawMessage `json:"data"`
		Errors []json.RawMessage
	}
	if json.Unmarshal(a, &v) != nil {
		return false
	}
	return len(v.Errors) == 0 && len(v.Data) > 0 && string(v.Data) != "null"
}
