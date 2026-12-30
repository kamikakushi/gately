package geoip

import (
	"fmt"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"
)

// ASNResult 表示一个 IP 的自治系统（ASN）查询结果。
type ASNResult struct {
	Number uint32 `json:"number,omitempty"`
	Org    string `json:"org,omitempty"`
}

// ASNDB 是线程安全的 ASN 查询库（支持 GeoLite2-ASN 与 DB-IP ASN Lite）。
type ASNDB struct {
	mu   sync.RWMutex
	r    *maxminddb.Reader
	size int64
}

// DefaultASN 是进程级共享 ASN 库，由 Web 服务模块管理。
var DefaultASN = &ASNDB{}

type asnRecord struct {
	Number uint32 `maxminddb:"autonomous_system_number"`
	Org    string `maxminddb:"autonomous_system_organization"`
}

// Load 打开 ASN 数据库文件，成功后替换并关闭旧库。
func (d *ASNDB) Load(path string) error {
	r, err := maxminddb.Open(path)
	if err != nil {
		return fmt.Errorf("读取 ASN 数据库失败: %w", err)
	}
	st, _ := os.Stat(path)
	d.mu.Lock()
	old := d.r
	d.r = r
	d.size = 0
	if st != nil {
		d.size = st.Size()
	}
	d.mu.Unlock()
	if old != nil {
		_ = old.Close()
	}
	return nil
}

// Close 关闭 ASN 数据库。
func (d *ASNDB) Close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.r != nil {
		_ = d.r.Close()
		d.r = nil
	}
}

// Info 返回 ASN 数据库概况。
func (d *ASNDB) Info() Info {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.r == nil {
		return Info{}
	}
	m := d.r.Metadata
	return Info{Loaded: true, Type: m.DatabaseType, BuildTime: time.Unix(int64(m.BuildEpoch), 0), Size: d.size}
}

// Lookup 返回 IP 的 ASN 编号与组织名；未加载或未收录时返回零值。
func (d *ASNDB) Lookup(addr netip.Addr) ASNResult {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.r == nil {
		return ASNResult{}
	}
	res := d.r.Lookup(addr.Unmap())
	if !res.Found() {
		return ASNResult{}
	}
	var rec asnRecord
	if res.Decode(&rec) != nil {
		return ASNResult{}
	}
	return ASNResult{Number: rec.Number, Org: rec.Org}
}

// Number 返回 IP 所属的 ASN 编号；未加载或未收录时返回 0。
func (d *ASNDB) Number(addr netip.Addr) uint32 {
	return d.Lookup(addr).Number
}
