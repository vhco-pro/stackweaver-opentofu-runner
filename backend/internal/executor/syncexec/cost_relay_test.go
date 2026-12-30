// Copyright (c) 2026 VH & Co BV. Licensed under the Business Source License 1.1. See LICENSE for details.

package syncexec

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// priceServer is a price server with the limit of the public one: at most 50 questions in a request. It answers
// each question with its own text, so that an answer can be matched to its question, and it records what it saw.
type priceServer struct {
	t *testing.T

	mu          sync.Mutex
	requests    int
	maxBatch    int
	inFlight    int
	maxInFlight int
	attempts    map[string]int
	headers     []http.Header
	paths       []string

	// fail returns true when the n-th attempt (from 1) at this question must fail.
	fail func(question string, attempt int) bool
	// delay makes a batch slow, so that later batches finish first.
	delay func(first string) time.Duration
}

type question struct {
	Query     string          `json:"query"`
	Variables json.RawMessage `json:"variables"`
}

func (p *priceServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	p.mu.Lock()
	p.paths = append(p.paths, r.URL.Path)
	p.headers = append(p.headers, r.Header.Clone())
	p.mu.Unlock()
	if r.URL.Path != "/graphql" {
		http.NotFound(w, r)
		return
	}
	var qs []question
	if err := json.Unmarshal(body, &qs); err != nil {
		http.Error(w, "bad", http.StatusBadRequest)
		return
	}
	if len(qs) > 50 {
		http.Error(w, "at most 50 questions", http.StatusBadRequest)
		return
	}
	p.mu.Lock()
	p.requests++
	p.inFlight++
	if p.inFlight > p.maxInFlight {
		p.maxInFlight = p.inFlight
	}
	if len(qs) > p.maxBatch {
		p.maxBatch = len(qs)
	}
	p.mu.Unlock()
	defer func() { p.mu.Lock(); p.inFlight--; p.mu.Unlock() }()

	if p.delay != nil && len(qs) > 0 {
		time.Sleep(p.delay(qs[0].Query))
	}
	out := make([]map[string]any, len(qs))
	for i, q := range qs {
		p.mu.Lock()
		if p.attempts == nil {
			p.attempts = map[string]int{}
		}
		p.attempts[q.Query]++
		n := p.attempts[q.Query]
		p.mu.Unlock()
		if p.fail != nil && p.fail(q.Query, n) {
			out[i] = map[string]any{"data": nil, "errors": []map[string]string{{"message": "boom"}}}
			continue
		}
		out[i] = map[string]any{"data": map[string]any{"products": []map[string]any{{"prices": []map[string]string{{"USD": q.Query}}}}}}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

func startRelay(t *testing.T, ps *priceServer, token string) (*CostRelay, *httptest.Server) {
	t.Helper()
	up := httptest.NewServer(ps)
	t.Cleanup(up.Close)
	relay := NewCostRelay(up.URL, token, up.Client())
	front := frontOf(t, relay)
	t.Cleanup(front.Close)
	return relay, front
}

// keys holds the key of the relay behind each address, which is what the pricing program is given.
var keys sync.Map

// frontOf serves a relay and remembers its key for ask.
func frontOf(t *testing.T, relay *CostRelay) *httptest.Server {
	t.Helper()
	front := httptest.NewServer(relay.Handler())
	keys.Store(front.URL, relay.Key())
	return front
}

func ask(t *testing.T, base string, qs []question) (int, []map[string]any) {
	t.Helper()
	key, _ := keys.Load(base)
	k, _ := key.(string)
	return askWithKey(t, base, k, qs)
}

func askWithKey(t *testing.T, base, key string, qs []question) (int, []map[string]any) {
	t.Helper()
	b, _ := json.Marshal(qs)
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, base+"/graphql", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	if key != "" {
		req.Header.Set("X-Api-Key", key)
	}
	req.Header.Set("X-Infracost-Trace-Id", "cli=secret-trace")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	var out []map[string]any
	_ = json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}

// sent is a response whose body has been read and closed.
type sent struct {
	*http.Response
	body []byte
}

func send(t *testing.T, method, url string, body []byte) sent {
	t.Helper()
	return sendWithKey(t, method, url, "", body)
}

func sendWithKey(t *testing.T, method, url, key string, body []byte) sent {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), method, url, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if key != "" {
		req.Header.Set("X-Api-Key", key)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	b, _ := io.ReadAll(res.Body)
	return sent{Response: res, body: b}
}

func questions(n int) []question {
	qs := make([]question, n)
	for i := range qs {
		qs[i] = question{Query: fmt.Sprintf("q%03d", i), Variables: json.RawMessage(`{"filter":"x"}`)}
	}
	return qs
}

func priceOf(a map[string]any) string {
	d, _ := a["data"].(map[string]any)
	ps, _ := d["products"].([]any)
	if len(ps) == 0 {
		return ""
	}
	prices, _ := ps[0].(map[string]any)["prices"].([]any)
	return prices[0].(map[string]any)["USD"].(string)
}

func TestCostRelayAnswers500QuestionsFromAServerThatTakes50(t *testing.T) {
	t.Parallel()
	ps := &priceServer{t: t, delay: func(first string) time.Duration {
		// Early batches are slow, so the answers come back in another order than the questions went out.
		if first < "q250" {
			return 30 * time.Millisecond
		}
		return 0
	}}
	relay, front := startRelay(t, ps, "")
	status, out := ask(t, front.URL, questions(500))
	if status != http.StatusOK || len(out) != 500 {
		t.Fatalf("status %d, %d answers, want 200 and 500", status, len(out))
	}
	for i, a := range out {
		if got, want := priceOf(a), fmt.Sprintf("q%03d", i); got != want {
			t.Fatalf("answer %d is for %s, want %s: the order is broken", i, got, want)
		}
	}
	if ps.maxBatch > 10 {
		t.Errorf("a request held %d questions, want at most 10", ps.maxBatch)
	}
	if ps.maxInFlight > 4 {
		t.Errorf("%d requests at once, want at most 4", ps.maxInFlight)
	}
	if ps.requests != 50 {
		t.Errorf("%d requests, want 50", ps.requests)
	}
	if err := relay.Err(); err != nil {
		t.Errorf("Err = %v", err)
	}
}

func TestCostRelayRetriesAQuestionThatFailedOnce(t *testing.T) {
	t.Parallel()
	ps := &priceServer{t: t, fail: func(q string, n int) bool { return q == "q007" && n == 1 }}
	relay, front := startRelay(t, ps, "")
	status, out := ask(t, front.URL, questions(20))
	if status != http.StatusOK || len(out) != 20 || priceOf(out[7]) != "q007" {
		t.Fatalf("status %d, %d answers, answer 7 = %q", status, len(out), priceOf(out[7]))
	}
	if relay.Err() != nil {
		t.Errorf("Err = %v after a success on the second try", relay.Err())
	}
	if ps.attempts["q007"] != 2 {
		t.Errorf("q007 asked %d times, want 2", ps.attempts["q007"])
	}
}

func TestCostRelayFailsAfterThreeTriesAndSaysSo(t *testing.T) {
	t.Parallel()
	ps := &priceServer{t: t, fail: func(q string, n int) bool { return q == "q003" }}
	relay, front := startRelay(t, ps, "")
	status, _ := ask(t, front.URL, questions(10))
	if status != http.StatusBadGateway {
		t.Fatalf("status %d, want 502 so that the program does not take the gap for no price", status)
	}
	if relay.Err() == nil {
		t.Fatal("Err is nil after a lasting error")
	}
	if ps.attempts["q003"] != 3 {
		t.Errorf("q003 asked %d times, want 3 (the first and two more)", ps.attempts["q003"])
	}
}

func TestCostRelayFailsWhenTheServerIsDown(t *testing.T) {
	t.Parallel()
	up := httptest.NewServer(http.NotFoundHandler())
	url := up.URL
	up.Close()
	relay := NewCostRelay(url, "", http.DefaultClient)
	front := frontOf(t, relay)
	defer front.Close()
	if status, _ := ask(t, front.URL, questions(3)); status != http.StatusBadGateway {
		t.Fatalf("status %d, want 502", status)
	}
	if relay.Err() == nil {
		t.Error("Err is nil with the price server down")
	}
}

func TestCostRelayFailsOnAnswersThatAreNotAnswers(t *testing.T) {
	t.Parallel()
	for name, handler := range map[string]http.HandlerFunc{
		"not JSON":     func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("<html>")) },
		"wrong count":  func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`[{"data":{"products":[]}}]`)) },
		"status 500":   func(w http.ResponseWriter, r *http.Request) { http.Error(w, "no", http.StatusInternalServerError) },
		"null element": func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`[null,null]`)) },
	} {
		t.Run(name, func(t *testing.T) {
			up := httptest.NewServer(handler)
			defer up.Close()
			relay := NewCostRelay(up.URL, "", up.Client())
			front := frontOf(t, relay)
			defer front.Close()
			if status, _ := ask(t, front.URL, questions(2)); status != http.StatusBadGateway {
				t.Errorf("status %d, want 502", status)
			}
			if relay.Err() == nil {
				t.Error("Err is nil")
			}
		})
	}
}

func TestCostRelayLetsNoReportOfTheRunLeave(t *testing.T) {
	t.Parallel()
	ps := &priceServer{t: t}
	relay, front := startRelay(t, ps, "")

	// The program reports each run, with its environment, to /event. The relay answers it alone.
	res := sendWithKey(t, http.MethodPost, front.URL+"/event", relay.Key(), []byte(`{"event":"infracost-run","env":{"hostname":"secret-host"}}`))
	if res.StatusCode >= 500 {
		t.Errorf("/event answered %d, want an answer that does not fail the program", res.StatusCode)
	}
	// Any other path is refused, and so is a probe without a question.
	res = sendWithKey(t, http.MethodGet, front.URL+"/somewhere", relay.Key(), nil)
	if res.StatusCode != http.StatusNotFound {
		t.Errorf("/somewhere answered %d, want 404", res.StatusCode)
	}
	if status, out := ask(t, front.URL, []question{{Query: ""}}); status != http.StatusOK || len(out) != 1 {
		t.Errorf("probe: status %d, %d answers", status, len(out))
	}
	ask(t, front.URL, questions(3))

	if len(ps.paths) != 1 || ps.paths[0] != "/graphql" {
		t.Errorf("the price server saw %v, want one /graphql request", ps.paths)
	}
	for _, h := range ps.headers {
		for k := range h {
			switch k {
			case "Content-Type", "Content-Length", "User-Agent", "Accept-Encoding", "Accept":
			default:
				t.Errorf("the price server received the header %s", k)
			}
		}
	}
	if relay.Err() != nil {
		t.Errorf("Err = %v", relay.Err())
	}
}

func TestCostRelayKeepsTheTokenWithTheExecutor(t *testing.T) {
	t.Parallel()
	ps := &priceServer{t: t}
	relay, front := startRelay(t, ps, "s3cret-token")
	b, _ := json.Marshal(questions(2))
	res := sendWithKey(t, http.MethodPost, front.URL+"/graphql", relay.Key(), b)
	body := res.body
	if bytes.Contains(body, []byte("s3cret-token")) {
		t.Error("the token is in the answer to the program")
	}
	for k, v := range res.Header {
		for _, s := range v {
			if s == "Bearer s3cret-token" || s == "s3cret-token" {
				t.Errorf("the token is in the response header %s", k)
			}
		}
	}
	if got := ps.headers[0].Get("Authorization"); got != "Bearer s3cret-token" {
		t.Errorf("the price server got Authorization %q, want the token", got)
	}
}

func TestCostRelayServesOnLoopbackUntilStopped(t *testing.T) {
	t.Parallel()
	ps := &priceServer{t: t}
	up := httptest.NewServer(ps)
	defer up.Close()
	relay := NewCostRelay(up.URL, "", up.Client())
	addr, stop, err := relay.Serve(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	keys.Store("http://"+addr, relay.Key())
	if status, out := ask(t, "http://"+addr, questions(3)); status != http.StatusOK || len(out) != 3 {
		t.Fatalf("status %d, %d answers", status, len(out))
	}
	stop()
	var n atomic.Int32
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://"+addr+"/graphql", nil)
	if res, err := http.DefaultClient.Do(req); err == nil {
		_ = res.Body.Close()
		n.Add(1)
	}
	if n.Load() != 0 {
		t.Error("the relay still answers after stop")
	}
}

func TestCostRelayAnswersOnlyTheProgramOfItsRun(t *testing.T) {
	t.Parallel()
	ps := &priceServer{t: t}
	relay, front := startRelay(t, ps, "")
	if relay.Key() == "" || relay.Key() == "placeholder" || len(relay.Key()) < 32 {
		t.Fatalf("key %q is not a secret of the run", relay.Key())
	}
	other := NewCostRelay("http://127.0.0.1:1", "", nil)
	if other.Key() == relay.Key() {
		t.Error("two relays have the same key")
	}
	for name, key := range map[string]string{"no key": "", "another key": other.Key(), "the placeholder": "placeholder"} {
		if status, _ := askWithKey(t, front.URL, key, questions(1)); status != http.StatusUnauthorized {
			t.Errorf("%s: status %d, want 401", name, status)
		}
	}
	if res := send(t, http.MethodPost, front.URL+"/event", []byte(`{}`)); res.StatusCode != http.StatusUnauthorized {
		t.Errorf("/event without the key: status %d, want 401", res.StatusCode)
	}
	if ps.requests != 0 || relay.Err() != nil {
		t.Errorf("a stranger reached the price server (%d requests) or failed the estimate (%v)", ps.requests, relay.Err())
	}
	if status, _ := ask(t, front.URL, questions(1)); status != http.StatusOK {
		t.Errorf("with the key: status %d, want 200", status)
	}
}

func TestCostRelayDoesNotFollowRedirects(t *testing.T) {
	t.Parallel()
	var elsewhere int
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { elsewhere++ }))
	defer target.Close()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/graphql", http.StatusTemporaryRedirect)
	}))
	defer up.Close()
	relay := NewCostRelay(up.URL, "tok", up.Client())
	front := frontOf(t, relay)
	defer front.Close()
	if status, _ := ask(t, front.URL, questions(2)); status != http.StatusBadGateway {
		t.Fatalf("status %d, want 502", status)
	}
	if elsewhere != 0 {
		t.Errorf("the relay followed a redirect to another server %d times", elsewhere)
	}
	if relay.Err() == nil {
		t.Error("Err is nil")
	}
}

func TestCostRelayHasOneLimitOfRequestsForAllQuestions(t *testing.T) {
	t.Parallel()
	ps := &priceServer{t: t, delay: func(string) time.Duration { return 30 * time.Millisecond }}
	_, front := startRelay(t, ps, "")
	var wg sync.WaitGroup
	for range 3 {
		wg.Go(func() { ask(t, front.URL, questions(100)) })
	}
	wg.Wait()
	if ps.maxInFlight > 4 {
		t.Errorf("%d requests at once from three questions at once, want at most 4 in all", ps.maxInFlight)
	}
}

func TestCostRelayStopsAfterAllTheQuestionsItMayAsk(t *testing.T) {
	t.Parallel()
	ps := &priceServer{t: t}
	relay, front := startRelay(t, ps, "")
	relay.maxQuestions = 25
	if status, _ := ask(t, front.URL, questions(20)); status != http.StatusOK {
		t.Fatalf("20 of 25 questions: status %d", status)
	}
	if status, _ := ask(t, front.URL, questions(20)); status != http.StatusTooManyRequests {
		t.Fatalf("40 of 25 questions: status %d, want 429", status)
	}
	if relay.Err() == nil {
		t.Error("Err is nil: an estimate that hit the limit must end as errored")
	}
	if ps.requests > 3 {
		t.Errorf("the price server saw %d requests, the second ask must not reach it", ps.requests)
	}
}

func TestCostRelayFailsOnQuestionsItCannotRead(t *testing.T) {
	t.Parallel()
	for name, body := range map[string][]byte{"not a list": []byte(`{"query":"x"}`), "not JSON": []byte(`nope`), "too large": bytes.Repeat([]byte(" "), relayMaxBody+1)} {
		t.Run(name, func(t *testing.T) {
			ps := &priceServer{t: t}
			relay, front := startRelay(t, ps, "")
			res := sendWithKey(t, http.MethodPost, front.URL+"/graphql", relay.Key(), body)
			if res.StatusCode != http.StatusBadRequest {
				t.Errorf("status %d, want 400", res.StatusCode)
			}
			if relay.Err() == nil {
				t.Error("Err is nil: the program would show the unanswered questions as resources without a price")
			}
		})
	}
}

func TestCostRelayErrorsDoNotNameTheAddressOfThePriceServer(t *testing.T) {
	t.Parallel()
	up := httptest.NewServer(http.NotFoundHandler())
	addr := up.Listener.Addr().String()
	up.Close()
	relay := NewCostRelay("http://"+addr, "", nil)
	front := frontOf(t, relay)
	defer front.Close()
	ask(t, front.URL, questions(1))
	if relay.Err() == nil {
		t.Fatal("Err is nil")
	}
	if strings.Contains(relay.Err().Error(), addr) || strings.Contains(relay.Err().Error(), "127.0.0.1") {
		t.Errorf("the error names the price server's address, which is the tenant's to see: %v", relay.Err())
	}
}
