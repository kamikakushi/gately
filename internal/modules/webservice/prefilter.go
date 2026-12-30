package webservice

import (
	"errors"
	"fmt"
	"net/http"
	"net/textproto"
	"strings"
	"unicode"

	"github.com/wangwanjie/gately/internal/events"
)

// 前置快筛动作（PreFilter.Action）
const (
	preFilterActionDefault = ""
	preFilterAction403     = "403"
	preFilterAction404     = "404"
	preFilterActionClose   = "close"
)

// PreFilter 是站点在 WAF 与限流之前执行的确定性前置快筛规则（零正则引擎开销）。
// 命中后直接按 Action（留空跟随站点 DenyClose）拒绝请求，不进入 Coraza WAF，
// 同时发布 waf.blocked 事件供入侵防护（guard）自动封禁重复触发的来源。
type PreFilter struct {
	Enable bool `json:"enable"`
	// DenyPaths 为禁止访问的路径前缀（大小写不敏感），例如 "/.env"、"/.git/"、"/wp-login.php"
	DenyPaths []string `json:"denyPaths,omitempty"`
	// DenySubstrings 为原始 URI（含查询串，大小写不敏感）禁止包含的字面特征，例如 "..;"、"%2eenv"、"169.254.169.254"
	DenySubstrings []string `json:"denySubstrings,omitempty"`
	// DenyUserAgents 为 User-Agent（大小写不敏感）禁止包含的关键字，例如 "sqlmap"、"nikto"、"nuclei"
	DenyUserAgents []string `json:"denyUserAgents,omitempty"`
	// HeaderRules 为按路径与 HTTP 方法校验必带请求头的规则
	HeaderRules []HeaderCheckRule `json:"headerRules,omitempty"`
	// Action 为命中时的处理方式：""（跟随站点 DenyClose）、"403"、"404"、"close"
	Action string `json:"action,omitempty"`
}

// HeaderCheckRule 是一条按路径前缀与 HTTP 方法校验必带请求头的规则。
type HeaderCheckRule struct {
	// Path 为路径前缀，按路径段边界匹配（/api 匹配 /api 与 /api/x，不匹配 /apix）
	Path string `json:"path"`
	// Methods 为限定的 HTTP 方法（大写，如 POST）；为空时匹配全部方法
	Methods []string `json:"methods,omitempty"`
	// ExemptPaths 为豁免校验的路径前缀（按路径段边界匹配）
	ExemptPaths []string `json:"exemptPaths,omitempty"`
	// ExemptMethods 为 ExemptPaths 生效的 HTTP 方法（大写，如 GET）；为空时对所有方法豁免
	ExemptMethods []string `json:"exemptMethods,omitempty"`
	// RequiredHeaders 为必须存在且去空后非空的请求头名称列表（大小写不敏感）
	RequiredHeaders []string `json:"requiredHeaders"`
}

// 规则数量上限，防止误配拖慢热路径
const (
	maxPreFilterEntries = 500
	maxHeaderRules      = 100
	maxPreFilterTextLen = 200
)

func (p *PreFilter) normalizeAndValidate() error {
	switch strings.TrimSpace(p.Action) {
	case preFilterActionDefault, preFilterAction403, preFilterAction404, preFilterActionClose:
		p.Action = strings.TrimSpace(p.Action)
	default:
		return fmt.Errorf("未知的前置快筛动作 %q（支持 403、404、close 或留空）", p.Action)
	}
	var err error
	if p.DenyPaths, err = cleanPreFilterList(p.DenyPaths, "禁止路径", true); err != nil {
		return err
	}
	if p.DenySubstrings, err = cleanPreFilterList(p.DenySubstrings, "禁止特征", false); err != nil {
		return err
	}
	if p.DenyUserAgents, err = cleanPreFilterList(p.DenyUserAgents, "禁止 User-Agent", false); err != nil {
		return err
	}
	if len(p.HeaderRules) > maxHeaderRules {
		return fmt.Errorf("请求头校验规则最多 %d 条", maxHeaderRules)
	}
	for i := range p.HeaderRules {
		if err := p.HeaderRules[i].normalizeAndValidate(); err != nil {
			return fmt.Errorf("第 %d 条请求头规则无效: %w", i+1, err)
		}
	}
	return nil
}

func cleanPreFilterList(items []string, label string, requireSlash bool) ([]string, error) {
	if len(items) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(items))
	seen := make(map[string]bool, len(items))
	for _, raw := range items {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if requireSlash && !strings.HasPrefix(s, "/") {
			return nil, fmt.Errorf("%s %q 需以 / 开头", label, s)
		}
		if len(out) >= maxPreFilterEntries {
			return nil, fmt.Errorf("%s最多 %d 条", label, maxPreFilterEntries)
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

func (r *HeaderCheckRule) normalizeAndValidate() error {
	r.Path = strings.TrimSpace(r.Path)
	if !strings.HasPrefix(r.Path, "/") || strings.ContainsAny(r.Path, " \t?#") {
		return fmt.Errorf("路径 %q 需以 / 开头且不含空格、? 或 #", r.Path)
	}
	var err error
	if r.Methods, err = normalizeHTTPMethods(r.Methods); err != nil {
		return err
	}
	if r.ExemptMethods, err = normalizeHTTPMethods(r.ExemptMethods); err != nil {
		return err
	}
	if r.ExemptPaths, err = cleanPreFilterList(r.ExemptPaths, "豁免路径", true); err != nil {
		return err
	}
	if len(r.RequiredHeaders) == 0 {
		return errors.New("至少填写一个必带请求头")
	}
	hdrs := make([]string, 0, len(r.RequiredHeaders))
	seen := make(map[string]bool, len(r.RequiredHeaders))
	for _, h := range r.RequiredHeaders {
		h = textproto.CanonicalMIMEHeaderKey(strings.TrimSpace(h))
		if h == "" || strings.ContainsAny(h, " \t:\r\n") {
			return fmt.Errorf("请求头名称 %q 无效", h)
		}
		if !seen[h] {
			seen[h] = true
			hdrs = append(hdrs, h)
		}
	}
	if len(hdrs) == 0 {
		return errors.New("至少填写一个必带请求头")
	}
	r.RequiredHeaders = hdrs
	return nil
}

func normalizeHTTPMethods(methods []string) ([]string, error) {
	if len(methods) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(methods))
	seen := make(map[string]bool, len(methods))
	for _, m := range methods {
		m = strings.ToUpper(strings.TrimSpace(m))
		if m == "" {
			continue
		}
		if !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

type compiledHeaderRule struct {
	path            string
	methods         map[string]bool
	exemptPaths     []string
	exemptMethods   map[string]bool
	requiredHeaders []string
}

type compiledPreFilter struct {
	denyPaths      []string
	denySubstrings []string
	denyUserAgents []string
	headerRules    []compiledHeaderRule
	action         string
}

func compilePreFilter(p PreFilter) *compiledPreFilter {
	if !p.Enable {
		return nil
	}
	c := &compiledPreFilter{action: p.Action}
	for _, s := range p.DenyPaths {
		if s = strings.ToLower(strings.TrimSpace(s)); s != "" {
			c.denyPaths = append(c.denyPaths, s)
		}
	}
	for _, s := range p.DenySubstrings {
		if s = strings.ToLower(strings.TrimSpace(s)); s != "" {
			c.denySubstrings = append(c.denySubstrings, s)
		}
	}
	for _, s := range p.DenyUserAgents {
		if s = strings.ToLower(strings.TrimSpace(s)); s != "" {
			c.denyUserAgents = append(c.denyUserAgents, s)
		}
	}
	for _, hr := range p.HeaderRules {
		chr := compiledHeaderRule{
			path:        hr.Path,
			exemptPaths: hr.ExemptPaths,
		}
		if len(hr.Methods) > 0 {
			chr.methods = make(map[string]bool, len(hr.Methods))
			for _, m := range hr.Methods {
				chr.methods[strings.ToUpper(m)] = true
			}
		}
		if len(hr.ExemptMethods) > 0 {
			chr.exemptMethods = make(map[string]bool, len(hr.ExemptMethods))
			for _, m := range hr.ExemptMethods {
				chr.exemptMethods[strings.ToUpper(m)] = true
			}
		}
		for _, h := range hr.RequiredHeaders {
			if h = textproto.CanonicalMIMEHeaderKey(strings.TrimSpace(h)); h != "" {
				chr.requiredHeaders = append(chr.requiredHeaders, h)
			}
		}
		if chr.path != "" && len(chr.requiredHeaders) > 0 {
			c.headerRules = append(c.headerRules, chr)
		}
	}
	if len(c.denyPaths) == 0 && len(c.denySubstrings) == 0 && len(c.denyUserAgents) == 0 && len(c.headerRules) == 0 {
		return nil
	}
	return c
}

// match 返回命中的拦截原因，空串表示放行。
func (c *compiledPreFilter) match(r *http.Request) string {
	if len(c.denyPaths) > 0 {
		lp := strings.ToLower(r.URL.Path)
		for _, p := range c.denyPaths {
			if strings.HasPrefix(lp, p) {
				return "path:" + p
			}
		}
	}
	if len(c.denySubstrings) > 0 {
		rawURI := r.RequestURI
		if rawURI == "" {
			rawURI = r.URL.RequestURI()
		}
		lu := strings.ToLower(rawURI)
		for _, sub := range c.denySubstrings {
			if strings.Contains(lu, sub) {
				return "uri:" + sub
			}
		}
	}
	if len(c.denyUserAgents) > 0 {
		lua := strings.ToLower(r.UserAgent())
		if lua != "" {
			for _, kw := range c.denyUserAgents {
				if strings.Contains(lua, kw) {
					return "ua:" + kw
				}
			}
		}
	}
	if len(c.headerRules) > 0 {
		path := r.URL.Path
		method := r.Method
		for i := range c.headerRules {
			hr := &c.headerRules[i]
			if !segmentPrefixMatch(path, hr.path) {
				continue
			}
			if hr.methods != nil && !hr.methods[method] {
				continue
			}
			if hr.isExempt(path, method) {
				continue
			}
			for _, name := range hr.requiredHeaders {
				if strings.TrimSpace(r.Header.Get(name)) == "" {
					return "missing-header:" + name
				}
			}
		}
	}
	return ""
}

func (hr *compiledHeaderRule) isExempt(path, method string) bool {
	if len(hr.exemptPaths) == 0 {
		return false
	}
	if hr.exemptMethods != nil && !hr.exemptMethods[method] {
		return false
	}
	for _, p := range hr.exemptPaths {
		if segmentPrefixMatch(path, p) {
			return true
		}
	}
	return false
}

// segmentPrefixMatch 按路径段边界匹配：/api 匹配 /api 与 /api/x，不匹配 /apix。
func segmentPrefixMatch(path, prefix string) bool {
	if prefix == "/" {
		return strings.HasPrefix(path, "/")
	}
	p := strings.TrimSuffix(prefix, "/")
	if path == p {
		return true
	}
	return strings.HasPrefix(path, p) && len(path) > len(p) && path[len(p)] == '/'
}

// reject 按前置快筛的 Action（留空跟随站点 DenyClose）拒绝请求。
func (h *siteHandler) rejectPreFilter(w http.ResponseWriter, r *http.Request, reason string) {
	client := clientAddr(r)
	h.block(w, blockWAF)
	h.reqLog(r).Warnf("拒绝 %s 访问 %s（前置快筛：%s）", client.Addr(), r.Host, reason)
	events.Publish(events.Event{
		Type:    events.WAFBlocked,
		Source:  h.site.Name,
		Level:   events.LevelWarn,
		Title:   "前置快筛拦截了请求",
		Message: r.Method + " " + safeEventText(r.Host) + safeEventText(r.URL.Path) + " (" + safeEventText(reason) + ")",
		Fields:  map[string]string{"ip": r.RemoteAddr, "host": safeEventText(r.Host), "path": safeEventText(r.URL.Path), "reason": safeEventText(reason)},
	})
	switch h.preFilter.action {
	case preFilterAction403:
		http.Error(w, "403 Forbidden", http.StatusForbidden)
	case preFilterAction404:
		http.Error(w, "404 Not Found", http.StatusNotFound)
	case preFilterActionClose:
		if rec, ok := w.(*statusRecorder); ok {
			rec.status = statusClosed
			rec.denied = true
		}
		panic(http.ErrAbortHandler)
	default:
		h.deny(w)
	}
}

func safeEventText(s string) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n >= maxPreFilterTextLen {
			break
		}
		if unicode.IsControl(r) {
			b.WriteByte(' ')
		} else {
			b.WriteRune(r)
		}
		n++
	}
	return b.String()
}
