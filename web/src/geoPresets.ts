// 常用国家/地区、ASN 编号、GeoIP/ASN 数据库下载地址与订阅 IP 列表预设。

export const COMMON_COUNTRY_CODES = [
  'CN', 'HK', 'MO', 'TW', 'SG', 'JP', 'KR', 'US', 'CA', 'GB',
  'DE', 'FR', 'NL', 'CH', 'SE', 'FI', 'PL', 'RU', 'UA', 'TR',
  'IN', 'VN', 'TH', 'MY', 'ID', 'PH', 'AU', 'NZ', 'BR', 'AE',
]

// countryGroupCodes 为快捷分组预设
export const COUNTRY_QUICK_GROUPS: { id: 'cn' | 'greaterChina' | 'sea'; codes: string[] }[] = [
  { id: 'cn', codes: ['CN'] },
  { id: 'greaterChina', codes: ['CN', 'HK', 'MO', 'TW'] },
  { id: 'sea', codes: ['SG', 'MY', 'TH', 'VN', 'ID', 'PH'] },
]

// countryLabel 用浏览器内置 Intl.DisplayNames 生成当前语言的国家名，不支持时仅显示代码
export function countryLabel(code: string, locale: string): string {
  const upper = code.trim().toUpperCase()
  try {
    const dn = new Intl.DisplayNames([locale], { type: 'region' })
    const name = dn.of(upper)
    if (name && name !== upper) {
      return `${name} (${upper})`
    }
  } catch {
    // 忽略旧环境不支持
  }
  return upper
}

export interface ASNPreset {
  number: number
  org: string
}

export const COMMON_ASN_PRESETS: ASNPreset[] = [
  { number: 15169, org: 'Google' },
  { number: 396982, org: 'Google Cloud' },
  { number: 13335, org: 'Cloudflare' },
  { number: 16509, org: 'Amazon AWS' },
  { number: 8075, org: 'Microsoft Azure' },
  { number: 45102, org: 'Alibaba Cloud' },
  { number: 132203, org: 'Tencent Cloud' },
  { number: 24940, org: 'Hetzner' },
  { number: 14061, org: 'DigitalOcean' },
  { number: 16276, org: 'OVH' },
  { number: 63949, org: 'Akamai / Linode' },
  { number: 4134, org: 'China Telecom (163)' },
  { number: 4837, org: 'China Unicom' },
  { number: 9808, org: 'China Mobile' },
]

// parseASNToken 支持用户输入 15169 或 AS15169 / as15169
export function parseASNToken(raw: string | number): number | null {
  if (typeof raw === 'number') {
    return Number.isInteger(raw) && raw > 0 ? raw : null
  }
  const s = raw.trim().toUpperCase().replace(/^AS/, '')
  if (!/^\d+$/.test(s)) {
    return null
  }
  const n = Number(s)
  return Number.isSafeInteger(n) && n > 0 ? n : null
}

export interface GeoDownloadPreset {
  label: string
  url: string
}

function currentMonth(): string {
  const d = new Date()
  const y = d.getFullYear()
  const m = String(d.getMonth() + 1).padStart(2, '0')
  return `${y}-${m}`
}

export function geoCountryDownloadPresets(): GeoDownloadPreset[] {
  return [
    { label: 'P3TERX GeoLite2-Country (GitHub)', url: 'https://github.com/P3TERX/GeoLite.mmdb/releases/latest/download/GeoLite2-Country.mmdb' },
    { label: 'P3TERX GeoLite2-Country (jsDelivr)', url: 'https://fastly.jsdelivr.net/gh/P3TERX/GeoLite.mmdb@download/GeoLite2-Country.mmdb' },
    { label: 'DB-IP Country Lite', url: `https://download.db-ip.com/free/dbip-country-lite-${currentMonth()}.mmdb.gz` },
  ]
}

export function geoAsnDownloadPresets(): GeoDownloadPreset[] {
  return [
    { label: 'P3TERX GeoLite2-ASN (GitHub)', url: 'https://github.com/P3TERX/GeoLite.mmdb/releases/latest/download/GeoLite2-ASN.mmdb' },
    { label: 'P3TERX GeoLite2-ASN (jsDelivr)', url: 'https://fastly.jsdelivr.net/gh/P3TERX/GeoLite.mmdb@download/GeoLite2-ASN.mmdb' },
    { label: 'DB-IP ASN Lite', url: `https://download.db-ip.com/free/dbip-asn-lite-${currentMonth()}.mmdb.gz` },
  ]
}

export interface IPListPreset {
  name: string
  url: string
  remark: string
}

export const COMMON_IP_LIST_PRESETS: IPListPreset[] = [
  { name: 'Cloudflare IPv4', url: 'https://www.cloudflare.com/ips-v4', remark: 'Cloudflare official IPv4 ranges' },
  { name: 'Cloudflare IPv6', url: 'https://www.cloudflare.com/ips-v6', remark: 'Cloudflare official IPv6 ranges' },
  { name: 'CN IPv4', url: 'https://ispip.clang.cn/all_cn.txt', remark: 'Mainland China IPv4 CIDRs' },
  { name: 'CN IPv6', url: 'https://ispip.clang.cn/all_cn_ipv6.txt', remark: 'Mainland China IPv6 CIDRs' },
  { name: 'FireHOL Level 1', url: 'https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset', remark: 'Common malicious IP feed' },
]
