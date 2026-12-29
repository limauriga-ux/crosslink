package core

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"reflect"
	"runtime"
	"sync"
	"time"

	appconfig "github.com/limauriga-ux/crosslink/internal/config"
	"github.com/limauriga-ux/crosslink/internal/corpendpoint"
	"github.com/limauriga-ux/crosslink/internal/daemonipc"
	"github.com/limauriga-ux/crosslink/internal/openvpnprofile"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/srs"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	boxrule "github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing/service"
)

const ruleInterval = 24 * time.Hour
const maxRuleBytes = 2 << 20

type ruleReceipt struct {
	Digest  string `json:"sha256"`
	ETag    string `json:"etag,omitempty"`
	Checked int64  `json:"checked"`
	Data    []byte `json:"data"`
}

func ruleDigest(b []byte) string { sum := sha256.Sum256(b); return hex.EncodeToString(sum[:]) }
func readPrivateRule(root *os.Root, name string, max int64) ([]byte, error) {
	info, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || (runtime.GOOS != "windows" && info.Mode().Perm() != 0600) || info.Size() > max {
		return nil, errors.New("invalid cache file")
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil || !os.SameFile(info, actual) {
		return nil, errors.New("cache file changed")
	}
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if int64(len(b)) > max {
		return nil, errors.New("cache file too large")
	}
	return b, err
}
func verifiedRuleReceipt(root *os.Root, item bundledRuleSet) (ruleReceipt, bool) {
	var r ruleReceipt
	// The receipt and its validated bytes are one atomic snapshot. A crash
	// between saving it and replacing the watched SRS cannot lose the last
	// verified generation: startup materializes the watched file again.
	raw, err := readPrivateRule(root, item.name+".json", 4*maxRuleBytes/3+4096)
	if err != nil || json.Unmarshal(raw, &r) != nil || r.Checked <= 0 || len(r.Data) == 0 || len(r.Data) > maxRuleBytes || ruleDigest(r.Data) != r.Digest {
		return ruleReceipt{}, false
	}
	return r, true
}
func ruleSource(item bundledRuleSet) string {
	if item.tag == domesticIPRuleSetTag {
		return "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs"
	}
	return "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs"
}

// Only the domain and destination-IP predicates belonging in these two feeds
// may become DIRECT rules. Parse with the same SRS reader as the live core.
func validateDomesticRule(ctx context.Context, item bundledRuleSet, b []byte) error {
	// The SRS parser stops after the declared rule count. Also consume the
	// compressed stream to EOF so a truncated trailer cannot be promoted.
	if len(b) < 4 {
		return errors.New("incomplete SRS header")
	}
	z, err := zlib.NewReader(bytes.NewReader(b[4:]))
	if err != nil {
		return err
	}
	expanded, err := io.Copy(io.Discard, io.LimitReader(z, 16*maxRuleBytes+1))
	z.Close()
	if err != nil {
		return err
	}
	if expanded > 16*maxRuleBytes {
		return errors.New("expanded rule set exceeds size limit")
	}
	compat, err := srs.Read(bytes.NewReader(b), false)
	if err != nil {
		return err
	}
	set, err := compat.Upgrade()
	if err != nil {
		return err
	}
	if len(set.Rules) == 0 {
		return errors.New("empty rule set")
	}
	for _, r := range set.Rules {
		opt := r.DefaultOptions
		if item.tag == domesticIPRuleSetTag {
			if opt.IPSet == nil {
				return errors.New("expected destination IP rules")
			}
			opt.IPSet = nil
		} else {
			if opt.DomainMatcher == nil && len(opt.DomainKeyword) == 0 && len(opt.DomainRegex) == 0 {
				return errors.New("expected domain rules")
			}
			opt.DomainMatcher = nil
			opt.DomainKeyword = nil
			opt.DomainRegex = nil
		}
		if !reflect.DeepEqual(opt, option.DefaultHeadlessRule{}) {
			return errors.New("unexpected condition in domestic rule set")
		}
		if _, err := boxrule.NewHeadlessRule(ctx, r); err != nil {
			return err
		}
	}
	return nil
}

// The updater owns one core generation. Closing waits for cancellation before
// a replacement generation can write to the same files. sing-box watches the
// two paths and applies valid files without restarting TUN or either VPN.
type ruleUpdateRequest struct {
	ctx  context.Context
	done chan error
}

type domesticUpdates struct {
	mu       sync.RWMutex
	status   []daemonipc.RuleUpdateStatus
	cancel   context.CancelFunc
	done     chan struct{}
	requests chan ruleUpdateRequest
	autoCh   chan bool
	auto     bool
}

func (u *domesticUpdates) snapshot() []daemonipc.RuleUpdateStatus {
	if u == nil {
		return nil
	}
	u.mu.RLock()
	defer u.mu.RUnlock()
	return append([]daemonipc.RuleUpdateStatus(nil), u.status...)
}

// setAuto switches scheduled checks on or off without rebuilding the core.
func (u *domesticUpdates) setAuto(value bool) {
	if u == nil || u.autoCh == nil {
		return
	}
	select {
	case u.autoCh <- value:
	default:
		select {
		case <-u.autoCh:
		default:
		}
		u.autoCh <- value
	}
}

func (u *domesticUpdates) close() {
	if u.cancel != nil {
		u.cancel()
	}
	<-u.done
}

// requestUpdate asks the live core generation to refresh both rule sets now.
// It works even when scheduled auto-update is disabled.
func (u *domesticUpdates) requestUpdate(ctx context.Context) error {
	if u == nil {
		return errors.New("domestic rule updates are unavailable")
	}
	done := make(chan error, 1)
	select {
	case u.requests <- ruleUpdateRequest{ctx: ctx, done: done}:
	case <-u.done:
		return errors.New("domestic rule updates are stopped")
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case err := <-done:
		return err
	case <-u.done:
		return errors.New("domestic rule updates are stopped")
	case <-ctx.Done():
		return ctx.Err()
	}
}

// A selector or a chained proxy may itself reference an enterprise endpoint.
// Validate all of its possible members, not just today's selected leaf: the
// public selection can change while a core generation is running.
func publicRuleEgress(manager adapter.OutboundManager, tag string, checked map[string]bool) bool {
	if tag == corpEndpointTag || tag == corpendpoint.PublicAuthOutboundTag || tag == openvpnprofile.EndpointTag {
		return false
	}
	if seen, ok := checked[tag]; ok {
		return seen
	}
	out, ok := manager.Outbound(tag)
	if !ok {
		return false
	}
	checked[tag] = false
	for _, next := range out.Dependencies() {
		if !publicRuleEgress(manager, next, checked) {
			return false
		}
	}
	if group, ok := out.(adapter.OutboundGroup); ok {
		for _, next := range group.All() {
			if !publicRuleEgress(manager, next, checked) {
				return false
			}
		}
	}
	checked[tag] = true
	return true
}

func startDomesticUpdates(parent context.Context, cfg *appconfig.Config, final string, egresses []string) *domesticUpdates {
	ctx, cancel := context.WithCancel(parent)
	u := &domesticUpdates{cancel: cancel, done: make(chan struct{}), requests: make(chan ruleUpdateRequest), autoCh: make(chan bool, 1), auto: cfg.Core.DomesticRuleAutoUpdate, status: make([]daemonipc.RuleUpdateStatus, len(domesticRuleSetFiles))}
	for i, item := range domesticRuleSetFiles {
		u.status[i].Name = item.name
	}
	go func() {
		defer close(u.done)
		root, err := openDomesticDirectory(cfg)
		if err != nil {
			u.failAll(err)
			return
		}
		defer root.Close()
		receipts := u.restore(root)
		opts := option.HTTPClientOptions{}
		opts.DomainResolver = &option.DomainResolveOptions{Server: publicDNSTagPrefix + "1-1"}
		if len(egresses) > 0 {
			opts.Detour = egresses[0]
			if !publicRuleEgress(service.FromContext[adapter.OutboundManager](ctx), opts.Detour, make(map[string]bool)) {
				err = errors.New("rule update egress includes an enterprise or unavailable outbound")
			}
		} else if final == directTag {
			opts.BindInterface = cfg.DirectOutbound.Interface
			if opts.BindInterface == "" {
				opts.BindInterface, err = detectPhysicalInterface()
			}
		} else {
			err = errors.New("no public egress for rule updates")
		}
		if err != nil {
			u.failAll(err)
			return
		}
		transport, err := service.FromContext[adapter.HTTPClientManager](ctx).ResolveTransport(ctx, service.FromContext[log.Factory](ctx).NewLogger("cn-rules"), opts)
		if err != nil {
			u.failAll(err)
			return
		}
		defer transport.CloseIdleConnections()
		client := &http.Client{Transport: transport, Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		u.run(ctx, root, client, receipts)
	}()
	return u
}
func (u *domesticUpdates) failAll(err error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	for i := range u.status {
		u.status[i].Error = err.Error()
	}
}
func (u *domesticUpdates) restore(root *os.Root) []ruleReceipt {
	receipts := make([]ruleReceipt, len(domesticRuleSetFiles))
	for i, item := range domesticRuleSetFiles {
		r, ok := verifiedRuleReceipt(root, item)
		if ok {
			receipts[i] = r
			u.mu.Lock()
			u.status[i].LastSuccess = r.Checked
			u.mu.Unlock()
		}
	}
	return receipts
}

func (u *domesticUpdates) run(ctx context.Context, root *os.Root, client *http.Client, receipts []ruleReceipt) {
	due := make([]time.Time, len(receipts))
	now := time.Now()
	auto := u.auto
	for i, r := range receipts {
		if r.Checked > 0 && r.Checked <= now.Unix() {
			due[i] = time.Unix(r.Checked, 0).Add(ruleInterval)
		}
	}
	for ctx.Err() == nil {
		var timer *time.Timer
		if auto {
			for i, item := range domesticRuleSetFiles {
				if !time.Now().Before(due[i]) {
					r, err := updateDomesticRule(ctx, root, item, client, receipts[i])
					if ctx.Err() != nil {
						return
					}
					u.mu.Lock()
					if err == nil {
						receipts[i] = r
						u.status[i].LastSuccess = r.Checked
						u.status[i].Error = ""
						due[i] = time.Unix(r.Checked, 0).Add(ruleInterval)
					} else {
						u.status[i].Error = err.Error()
						due[i] = time.Now().Add(time.Hour)
					}
					u.mu.Unlock()
				}
			}
		}
		var timerC <-chan time.Time
		if auto {
			var next time.Time
			for _, at := range due {
				if next.IsZero() || at.Before(next) {
					next = at
				}
			}
			if !next.IsZero() {
				timer = time.NewTimer(max(time.Until(next), 0))
				timerC = timer.C
			}
		}
		select {
		case value := <-u.autoCh:
			auto = value
			if timer != nil {
				timer.Stop()
			}
		case req := <-u.requests:
			if timer != nil {
				timer.Stop()
			}
			req.done <- u.updateAll(req.ctx, root, client, receipts, due)
		case <-timerC:
		case <-ctx.Done():
			if timer != nil {
				timer.Stop()
			}
			return
		}
	}
}

// updateAll fetches both feeds concurrently so a manual update stays well
// inside the IPC deadline even when one source is slow.
func (u *domesticUpdates) updateAll(ctx context.Context, root *os.Root, client *http.Client, receipts []ruleReceipt, due []time.Time) error {
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	errs := make([]error, len(domesticRuleSetFiles))
	for i, item := range domesticRuleSetFiles {
		wg.Add(1)
		go func(index int, item bundledRuleSet) {
			defer wg.Done()
			r, err := updateDomesticRule(ctx, root, item, client, receipts[index])
			if ctx.Err() != nil && err != nil {
				errs[index] = err
				return
			}
			u.mu.Lock()
			if err == nil {
				receipts[index] = r
				u.status[index].LastSuccess = r.Checked
				u.status[index].Error = ""
				due[index] = time.Unix(r.Checked, 0).Add(ruleInterval)
			} else {
				errs[index] = err
				u.status[index].Error = err.Error()
				due[index] = time.Now().Add(time.Hour)
			}
			u.mu.Unlock()
		}(i, item)
	}
	wg.Wait()
	return errors.Join(errs...)
}
func updateDomesticRule(ctx context.Context, root *os.Root, item bundledRuleSet, client *http.Client, old ruleReceipt) (ruleReceipt, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ruleSource(item), nil)
	if err != nil {
		return old, err
	}
	if old.ETag != "" {
		req.Header.Set("If-None-Match", old.ETag)
	}
	resp, err := client.Do(req)
	if err != nil {
		return old, err
	}
	defer resp.Body.Close()
	r := old
	switch resp.StatusCode {
	case http.StatusNotModified:
		if old.Digest == "" || old.ETag == "" {
			return old, errors.New("304 without a verified cache")
		}
	case http.StatusOK:
		b, err := io.ReadAll(io.LimitReader(resp.Body, maxRuleBytes+1))
		if err != nil {
			return old, err
		}
		if len(b) > maxRuleBytes {
			return old, errors.New("rule set exceeds size limit")
		}
		r.Digest = ruleDigest(b)
		if r.Digest != old.Digest {
			if err := validateDomesticRule(ctx, item, b); err != nil {
				return old, fmt.Errorf("invalid %s: %w", item.name, err)
			}
			if err := ctx.Err(); err != nil {
				return old, err
			}
			r.Data = b
		}
		r.ETag = resp.Header.Get("ETag")
		if len(r.ETag) > 1024 {
			r.ETag = ""
		}
	default:
		return old, fmt.Errorf("rule source returned HTTP %d", resp.StatusCode)
	}
	r.Checked = time.Now().Unix()
	receipt, err := json.Marshal(r)
	if err != nil {
		return old, err
	}
	domesticFilesMu.Lock()
	defer domesticFilesMu.Unlock()
	if err := ctx.Err(); err != nil {
		return old, err
	}
	if err = writeRuleSetIfChanged(root, item.name+".json", receipt); err != nil {
		return old, err
	}
	if err = writeRuleSetIfChanged(root, item.name, r.Data); err != nil {
		return old, err
	}
	return r, nil
}
