package core

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/limauriga-ux/crosslink/internal/daemonipc"
	"github.com/limauriga-ux/crosslink/internal/testutil"
	"github.com/sagernet/sing-box/common/srs"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
)

type ruleRoundTrip func(*http.Request) (*http.Response, error)

func (f ruleRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func newTestDomainSet(t *testing.T, domain string) []byte {
	t.Helper()
	var out bytes.Buffer
	err := srs.Write(&out, option.PlainRuleSet{Rules: []option.HeadlessRule{{Type: C.RuleTypeDefault, DefaultOptions: option.DefaultHeadlessRule{Domain: []string{domain}}}}}, C.RuleSetVersion1)
	if err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func TestDomesticUpdateOfflineCacheAndRejectedReplacement(t *testing.T) {
	home := t.TempDir()
	testutil.SetHome(t, home)
	dir := filepath.Join(home, ".crosslink", "rulesets")
	cfg := domesticRuleSetTestConfig(t, dir)
	if _, err := ensureDomesticRuleSets(cfg); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	item := domesticRuleSetFiles[0]
	bundle, _ := bundledDomesticRuleSets.ReadFile(item.source)
	fresh := newTestDomainSet(t, "only-in-update.example")
	body := fresh
	code := 200
	var received string
	client := &http.Client{Transport: ruleRoundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != ruleSource(item) {
			t.Fatalf("unexpected source %s", r.URL)
		}
		received = r.Header.Get("If-None-Match")
		return &http.Response{StatusCode: code, Header: http.Header{"Etag": {`"one"`}}, Body: io.NopCloser(bytes.NewReader(body))}, nil
	})}
	ctx := context.Background()
	check := func(expected []byte) {
		t.Helper()
		got, err := root.ReadFile(item.name)
		if err != nil || !bytes.Equal(got, expected) {
			t.Fatalf("wrong live cache (err=%v)", err)
		}
	}
	check(bundle)
	code = 503
	if _, err := updateDomesticRule(ctx, root, item, client, ruleReceipt{}); err == nil {
		t.Fatal("offline source accepted")
	}
	check(bundle)
	code = 200
	r, err := updateDomesticRule(ctx, root, item, client, ruleReceipt{})
	if err != nil {
		t.Fatal(err)
	}
	check(fresh)
	if _, err := ensureDomesticRuleSets(cfg); err != nil {
		t.Fatal(err)
	}
	check(fresh)
	saved, ok := verifiedRuleReceipt(root, item)
	if !ok || saved.Digest != ruleDigest(fresh) || saved.Checked == 0 {
		t.Fatal("updated cache not restored on restart")
	}
	code = 304
	if _, err = updateDomesticRule(ctx, root, item, client, r); err != nil || received != `"one"` {
		t.Fatalf("conditional update: %q %v", received, err)
	}
	check(fresh)
	ipData, _ := bundledDomesticRuleSets.ReadFile(domesticRuleSetFiles[1].source)
	if err = validateDomesticRule(ctx, domesticRuleSetFiles[1], ipData); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{[]byte("not srs"), fresh[:len(fresh)-2], ipData, bytes.Repeat([]byte{'x'}, maxRuleBytes+1)} {
		code = 200
		body = bad
		if _, err = updateDomesticRule(ctx, root, item, client, r); err == nil {
			t.Fatal("invalid response replaced good rules")
		}
		check(fresh)
	}
	if err := root.WriteFile(item.name, []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ensureDomesticRuleSets(cfg); err != nil {
		t.Fatal(err)
	}
	check(fresh)
	if err := root.WriteFile(item.name+".json", []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ensureDomesticRuleSets(cfg); err != nil {
		t.Fatal(err)
	}
	check(bundle)
}

func TestDomesticUpdateHotReloadsLiveRouter(t *testing.T) {
	home := t.TempDir()
	testutil.SetHome(t, home)
	dir := filepath.Join(home, ".crosslink", "test")
	cfg := adversarialCoreConfig(dir, "", "")
	m := startAdversarialCore(t, cfg)
	instance := m.instance
	live, ok := instance.Router().RuleSet(domesticDomainRuleSetTag)
	if !ok {
		t.Fatal("missing live rule set")
	}
	name := "only-in-update.example"
	metadata := domainMetadata(name)
	if live.Match(&metadata) {
		t.Fatal("bundled rule unexpectedly matches test name")
	}
	root, err := openDomesticDirectory(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	fresh := newTestDomainSet(t, name)
	client := &http.Client{Transport: ruleRoundTrip(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(fresh))}, nil
	})}
	if _, err = updateDomesticRule(context.Background(), root, domesticRuleSetFiles[0], client, ruleReceipt{}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for !live.Match(&metadata) {
		if time.Now().After(deadline) {
			t.Fatal("running core did not acquire the updated domain")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if m.instance != instance {
		t.Fatal("data update replaced the tunnel core")
	}
}

func TestReloadingAutoUpdatePreferenceKeepsCoreRunning(t *testing.T) {
	home := t.TempDir()
	testutil.SetHome(t, home)
	dir := filepath.Join(home, ".crosslink", "test")
	cfg := adversarialCoreConfig(dir, "", "")
	m := startAdversarialCore(t, cfg)
	instance := m.instance
	next := *cfg
	next.Core.DomesticRuleAutoUpdate = true
	if err := m.Reload(&next); err != nil {
		t.Fatal(err)
	}
	if m.instance != instance {
		t.Fatal("toggling domestic auto-update restarted the sing-box core")
	}
	if !m.cfg.Core.DomesticRuleAutoUpdate || m.domesticUpdates == nil {
		t.Fatal("auto-update preference did not reach the live updater")
	}
}

// Do not even resolve the update host through a group that could switch into
// a corporate tunnel while the core is running. The bundled policy stays live.
func TestDomesticUpdateRefusesMixedEnterpriseGroup(t *testing.T) {
	home := t.TempDir()
	testutil.SetHome(t, home)
	dir := filepath.Join(home, ".crosslink", "test")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "proxy.json")
	if err := os.WriteFile(p, []byte(`{"outbounds":[{"type":"http","tag":"edge","server":"127.0.0.1","server_port":1},{"type":"selector","tag":"Proxy","outbounds":["edge","corp"],"default":"edge"}],"route":{"final":"Proxy"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	m := startAdversarialCore(t, adversarialCoreConfig(dir, p, ""))
	select {
	case <-m.domesticUpdates.done:
	case <-time.After(3 * time.Second):
		t.Fatal("updater did not reject a mixed enterprise group")
	}
	for _, s := range m.domesticUpdates.snapshot() {
		if s.Error == "" || s.LastSuccess != 0 {
			t.Fatalf("unexpected update through mixed enterprise group: %+v", s)
		}
	}
	meta := domainMetadata("www.taobao.com")
	set, _ := m.instance.Router().RuleSet(domesticDomainRuleSetTag)
	if !set.Match(&meta) {
		t.Fatal("offline fallback lost bundled domestic policy")
	}
}

func TestDomesticUpdatesAreOptInAndManuallyRefreshable(t *testing.T) {
	home := t.TempDir()
	testutil.SetHome(t, home)
	cfg := domesticRuleSetTestConfig(t, filepath.Join(home, ".crosslink", "rulesets"))
	if _, err := ensureDomesticRuleSets(cfg); err != nil {
		t.Fatal(err)
	}
	root, err := openDomesticDirectory(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	var attempts atomic.Int32
	client := &http.Client{Transport: ruleRoundTrip(func(req *http.Request) (*http.Response, error) {
		attempts.Add(1)
		for _, item := range domesticRuleSetFiles {
			if req.URL.String() == ruleSource(item) {
				b, _ := bundledDomesticRuleSets.ReadFile(item.source)
				return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(b))}, nil
			}
		}
		return nil, io.EOF
	})}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	u := &domesticUpdates{
		status:   make([]daemonipc.RuleUpdateStatus, 2),
		requests: make(chan ruleUpdateRequest),
		autoCh:   make(chan bool, 1),
		auto:     false,
	}
	done := make(chan struct{})
	go func() { defer close(done); u.run(ctx, root, client, u.restore(root)) }()
	time.Sleep(150 * time.Millisecond)
	if got := attempts.Load(); got != 0 {
		t.Fatalf("auto-update off still fetched %d times", got)
	}
	if err := u.requestUpdate(ctx); err != nil {
		t.Fatal(err)
	}
	if got := attempts.Load(); got != 2 {
		t.Fatalf("manual update fetched %d times, want 2", got)
	}
	for _, status := range u.snapshot() {
		if status.LastSuccess == 0 || status.Error != "" {
			t.Fatalf("manual update status = %+v", status)
		}
	}
	cancel()
	<-done
}

func TestDomesticUpdatesResumeWithoutFetchingFreshFiles(t *testing.T) {
	home := t.TempDir()
	testutil.SetHome(t, home)
	cfg := domesticRuleSetTestConfig(t, filepath.Join(home, ".crosslink", "rulesets"))
	if _, err := ensureDomesticRuleSets(cfg); err != nil {
		t.Fatal(err)
	}
	root, err := openDomesticDirectory(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	attempt := make(chan string, 4)
	client := &http.Client{Transport: ruleRoundTrip(func(req *http.Request) (*http.Response, error) {
		for _, item := range domesticRuleSetFiles {
			if req.URL.String() == ruleSource(item) {
				b, _ := bundledDomesticRuleSets.ReadFile(item.source)
				attempt <- item.name
				return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(b))}, nil
			}
		}
		t.Error("unexpected source")
		return nil, io.EOF
	})}
	for _, item := range domesticRuleSetFiles {
		if _, err := updateDomesticRule(ctx, root, item, client, ruleReceipt{}); err != nil {
			t.Fatal(err)
		}
		<-attempt
	}
	u := &domesticUpdates{status: make([]daemonipc.RuleUpdateStatus, 2), auto: true}
	done := make(chan struct{})
	go func() { defer close(done); u.run(ctx, root, client, u.restore(root)) }()
	deadline := time.After(3 * time.Second)
	for u.snapshot()[1].LastSuccess == 0 {
		select {
		case <-attempt:
			t.Fatal("fresh cache triggered download")
		case <-deadline:
			t.Fatal("cached timestamps unavailable")
		case <-time.After(time.Millisecond):
		}
	}
	cancel()
	<-done
	select {
	case p := <-attempt:
		t.Fatalf("unexpected download %s", p)
	default:
	}
}
