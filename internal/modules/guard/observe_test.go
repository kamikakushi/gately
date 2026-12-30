package guard

import (
	"io"
	"log"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/wangwanjie/gately/internal/banlist"
	"github.com/wangwanjie/gately/internal/events"
	"github.com/wangwanjie/gately/internal/logbuf"
)

func TestJailObserveAndEventFilter(t *testing.T) {
	banlist.Default.Unban("198.51.100.51")
	banlist.Default.Unban("198.51.100.52")
	t.Cleanup(func() {
		banlist.Default.Unban("198.51.100.51")
		banlist.Default.Unban("198.51.100.52")
	})

	logs := logbuf.New(50, log.New(io.Discard, "", 0))
	m := &Module{logs: logs}
	s := Settings{BanSeconds: 600, IgnorePrivate: true}
	m.settings.Store(&s)

	obsJail := &jailRunner{
		m:        m,
		jail:     Jail{Key: "obs", Name: "WAF观察", Enable: true, Source: SourceEvent, Target: events.WAFBlocked, MaxRetry: 2, FindTime: 300, BanTime: 3600, Observe: true},
		stats:    &jailStats{},
		attempts: map[string][]time.Time{},
	}
	cidCfg := Jail{Key: "cid", Name: "缺头联动", Enable: true, Source: SourceEvent, Target: events.WAFBlocked, Filter: "missing-header:X-Client-Id", MaxRetry: 2, FindTime: 300, BanTime: 3600, Observe: false}
	if err := cidCfg.Validate(); err != nil {
		t.Fatalf("SourceEvent 带 reason 过滤应通过校验: %v", err)
	}
	cidJail := &jailRunner{
		m:        m,
		jail:     cidCfg,
		stats:    &jailStats{},
		attempts: map[string][]time.Time{},
	}
	m.jails = map[string]*jailRunner{"obs": obsJail, "cid": cidJail}

	// 2 次普通 SQLi WAF 事件：仅触发观察规则日志，绝不写入封禁表
	for i := 0; i < 2; i++ {
		m.onEvent(events.Event{
			Type:    events.WAFBlocked,
			Message: "GET app.test/search",
			Fields:  map[string]string{"ip": "198.51.100.51:1234", "reason": "sqli"},
		})
	}
	if banlist.Default.Banned(netip.MustParseAddr("198.51.100.51")) {
		t.Fatal("观察模式规则不应实际封禁 198.51.100.51")
	}
	entries := logs.Query(0, 0, 0, nil)
	foundObs := false
	for _, e := range entries {
		if strings.Contains(e.Message, "[观察]") && strings.Contains(e.Message, "198.51.100.51") {
			foundObs = true
		}
	}
	if !foundObs {
		t.Fatalf("观察模式应记录 [观察] 日志，实际: %+v", entries)
	}

	// 2 次 missing-header:X-Client-Id 事件：精准命中缺头联动规则并实际封禁
	for i := 0; i < 2; i++ {
		m.onEvent(events.Event{
			Type:    events.WAFBlocked,
			Message: "GET app.test/api/ping (missing-header:X-Client-Id)",
			Fields:  map[string]string{"ip": "198.51.100.52:1234", "reason": "missing-header:X-Client-Id"},
		})
	}
	if !banlist.Default.Banned(netip.MustParseAddr("198.51.100.52")) {
		t.Fatal("缺头联动规则应实际封禁 198.51.100.52")
	}
}
