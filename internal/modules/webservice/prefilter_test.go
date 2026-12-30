package webservice

import (
	"io"
	"log"
	"net/http"
	"testing"

	"github.com/wangwanjie/gately/internal/events"
	"github.com/wangwanjie/gately/internal/logbuf"
)

func TestPreFilterValidation(t *testing.T) {
	bad := []PreFilter{
		{Enable: true, Action: "500"},
		{Enable: true, DenyPaths: []string{"no-leading-slash"}},
		{Enable: true, HeaderRules: []HeaderCheckRule{{Path: "api", RequiredHeaders: []string{"X-Client-Id"}}}},
		{Enable: true, HeaderRules: []HeaderCheckRule{{Path: "/api"}}},
		{Enable: true, HeaderRules: []HeaderCheckRule{{Path: "/api", RequiredHeaders: []string{"Bad:Header"}}}},
		{Enable: true, HeaderRules: []HeaderCheckRule{{Path: "/api", ExemptPaths: []string{"relative"}, RequiredHeaders: []string{"X-Client-Id"}}}},
	}
	for i, pf := range bad {
		if err := pf.normalizeAndValidate(); err == nil {
			t.Errorf("case %d: 期望校验失败，实际通过: %+v", i, pf)
		}
	}

	ok := PreFilter{
		Enable:         true,
		DenyPaths:      []string{" /.env ", "/.env", "/.git/"},
		DenySubstrings: []string{"..;", "%2eenv"},
		DenyUserAgents: []string{"sqlmap"},
		HeaderRules: []HeaderCheckRule{{
			Path:            "/api",
			Methods:         []string{"get", "POST", "post"},
			ExemptPaths:     []string{"/api/media"},
			ExemptMethods:   []string{"get"},
			RequiredHeaders: []string{"x-client-id", "X-Client-Id"},
		}},
		Action: "close",
	}
	if err := ok.normalizeAndValidate(); err != nil {
		t.Fatalf("合法配置不应失败: %v", err)
	}
	if len(ok.DenyPaths) != 2 {
		t.Fatalf("DenyPaths 应去重: %v", ok.DenyPaths)
	}
	if got := ok.HeaderRules[0].RequiredHeaders; len(got) != 1 || got[0] != "X-Client-Id" {
		t.Fatalf("RequiredHeaders 应规范化去重: %v", got)
	}
	if got := ok.HeaderRules[0].Methods; len(got) != 2 || got[0] != "GET" || got[1] != "POST" {
		t.Fatalf("Methods 应大写去重: %v", got)
	}
}

func TestPreFilterShortCircuitsBeforeWAF(t *testing.T) {
	evCh := make(chan events.Event, 16)
	unsub := events.Subscribe(func(e events.Event) {
		if e.Type == events.WAFBlocked {
			evCh <- e
		}
	})
	t.Cleanup(unsub)

	logs := logbuf.New(50, log.New(io.Discard, "", 0))
	l := Listener{
		Sites: []Site{{
			Enable:    true,
			Name:      "app",
			Domains:   []string{"app.test"},
			Type:      TypeText,
			Text:      "ok",
			AccessLog: true,
			PreFilter: PreFilter{
				Enable:         true,
				DenyPaths:      []string{"/.env", "/.git/", "/wp-login.php", "/api/actuator/"},
				DenySubstrings: []string{"..;", "%2eenv", "169.254.169.254"},
				DenyUserAgents: []string{"sqlmap", "nuclei"},
				HeaderRules: []HeaderCheckRule{{
					Path:            "/api",
					ExemptPaths:     []string{"/api/tg-workbench/media", "/api/resource/file"},
					ExemptMethods:   []string{"GET"},
					RequiredHeaders: []string{"X-Client-Id"},
				}},
				Action: "403",
			},
		}},
	}
	addr, _ := startRunnerLogs(t, l, nil, nil, logs)
	c := noRedirect()
	cid := map[string]string{"X-Client-Id": "abc123"}

	cases := []struct {
		name   string
		method string
		path   string
		hdrs   map[string]string
		want   int
	}{
		{"正常 /api 带头", "GET", "/api/ping", cid, 200},
		{"路径段边界 /apix 无需头", "GET", "/apix/ping", nil, 200},
		{"缺失 X-Client-Id", "GET", "/api/ping", nil, 403},
		{"空白 X-Client-Id", "GET", "/api/ping", map[string]string{"X-Client-Id": "   "}, 403},
		{"豁免 GET 媒体无头", "GET", "/api/tg-workbench/media/a.jpg", nil, 200},
		{"豁免 GET 文件无头", "GET", "/api/resource/file/a.png", nil, 200},
		{"非 GET 媒体无头被拦", "POST", "/api/tg-workbench/media/a.jpg", nil, 403},
		{"禁止路径 /.env", "GET", "/.env", cid, 403},
		{"禁止路径 /.env.prod", "GET", "/.env.prod", cid, 403},
		{"禁止路径 /.git/config", "GET", "/.git/config", cid, 403},
		{"禁止路径 /wp-login.php", "GET", "/wp-login.php", cid, 403},
		{"禁止路径 /api/actuator/health", "GET", "/api/actuator/health", cid, 403},
		{"字面特征 ..; 穿越", "GET", "/api/foo/..;/bar", cid, 403},
		{"字面特征 %2eenv 编码", "GET", "/backend/%2eenv", cid, 403},
		{"字面特征 SSRF 169.254.169.254", "GET", "/api/fetch?url=http://169.254.169.254/", cid, 403},
		{"扫描器 UA sqlmap", "GET", "/api/ping", map[string]string{"X-Client-Id": "abc123", "User-Agent": "sqlmap/1.8"}, 403},
		{"正常 node UA 放行", "GET", "/api/ping", map[string]string{"X-Client-Id": "abc123", "User-Agent": "node"}, 200},
	}

	for _, tc := range cases {
		req, err := http.NewRequest(tc.method, "http://"+addr+tc.path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = "app.test"
		for k, v := range tc.hdrs {
			req.Header.Set(k, v)
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatalf("%s: 请求失败: %v", tc.name, err)
		}
		resp.Body.Close()
		if resp.StatusCode != tc.want {
			t.Errorf("%s: got %d want %d", tc.name, resp.StatusCode, tc.want)
		}
	}

	// 验证确实发布了 waf.blocked 事件给入侵防护
	select {
	case ev := <-evCh:
		if ev.Source != "app" || ev.Fields["reason"] == "" {
			t.Fatalf("WAFBlocked 事件字段异常: %+v", ev)
		}
	default:
		t.Fatal("前置快筛拦截应发布 waf.blocked 事件")
	}
}

func TestPreFilterActionClose(t *testing.T) {
	l := Listener{
		Sites: []Site{{
			Enable:  true,
			Name:    "close",
			Domains: []string{"close.test"},
			Type:    TypeText,
			Text:    "ok",
			PreFilter: PreFilter{
				Enable:    true,
				DenyPaths: []string{"/.env"},
				Action:    "close",
			},
		}},
	}
	logs := logbuf.New(10, log.New(io.Discard, "", 0))
	addr, _ := startRunnerLogs(t, l, nil, nil, logs)
	fresh := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	req, _ := http.NewRequest("GET", "http://"+addr+"/.env", nil)
	req.Host = "close.test"
	if resp, err := fresh.Do(req); err == nil {
		resp.Body.Close()
		t.Fatalf("Action=close 应直接断开连接，实际返回 %d", resp.StatusCode)
	}
}

func TestPreFilterAction404AndDefaultFollowsDenyClose(t *testing.T) {
	logs := logbuf.New(10, log.New(io.Discard, "", 0))
	l := Listener{
		Sites: []Site{
			{
				Enable: true, Name: "nf", Domains: []string{"nf.test"}, Type: TypeText, Text: "ok",
				PreFilter: PreFilter{Enable: true, DenyPaths: []string{"/secret"}, Action: "404"},
			},
			{
				Enable: true, Name: "follow", Domains: []string{"follow.test"}, Type: TypeText, Text: "ok", DenyClose: true,
				PreFilter: PreFilter{Enable: true, DenyPaths: []string{"/secret"}},
			},
		},
	}
	addr, _ := startRunnerLogs(t, l, nil, nil, logs)
	c := noRedirect()
	req, _ := http.NewRequest("GET", "http://"+addr+"/secret", nil)
	req.Host = "nf.test"
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("Action=404 请求失败: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("Action=404 期望 404，实际 %d", resp.StatusCode)
	}
	fresh := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	req2, _ := http.NewRequest("GET", "http://"+addr+"/secret", nil)
	req2.Host = "follow.test"
	if resp2, err := fresh.Do(req2); err == nil {
		resp2.Body.Close()
		t.Fatalf("Action='' 且 DenyClose=true 应断开连接，实际返回 %d", resp2.StatusCode)
	}
}
