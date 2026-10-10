package xray

import (
	"errors"
	"strings"

	"github.com/GFW-knocker/Xray-core/common/geodata"
	xnet "github.com/GFW-knocker/Xray-core/common/net"
	"github.com/lilendian0x00/xray-knife/v11/pkg/core/mtproto"
	"github.com/lilendian0x00/xray-knife/v11/pkg/core/protocol"
)

// NormalizeLink trims a share link and lower-cases its scheme, so
// "VLESS://..." parses like "vless://...". Links without "://" are
// returned trimmed.
func NormalizeLink(link string) string {
	link = strings.TrimSpace(link)
	scheme, rest, found := strings.Cut(link, "://")
	if !found {
		return link
	}
	return strings.ToLower(scheme) + "://" + rest
}

func (c *Core) CreateProtocol(configLink string) (protocol.Protocol, error) {
	configLink = NormalizeLink(configLink)

	if mtproto.IsProxyLink(configLink) {
		return nil, mtproto.ErrNotProxyable
	}

	// Read the scheme without url.Parse: a remark such as "#100%" is not
	// a valid URL fragment, but the link is otherwise fine.
	scheme, _, found := strings.Cut(configLink, "://")
	if !found {
		return nil, errors.New("invalid xray protocol")
	}

	switch scheme {
	case protocol.VmessIdentifier:
		return NewVmess(configLink), nil
	case protocol.VlessIdentifier:
		return NewVless(configLink), nil
	case protocol.MVlessIdentifier:
		return NewMVless(configLink), nil
	case protocol.ShadowsocksIdentifier:
		return NewShadowsocks(configLink), nil
	case protocol.TrojanIdentifier:
		return NewTrojan(configLink), nil
	case protocol.SocksIdentifier, "socks5", "socks5h":
		return NewSocks(configLink), nil
	case protocol.WireguardIdentifier:
		return NewWireguard(configLink), nil
	case protocol.Hysteria2Identifier, "hy2":
		return NewHysteria2(configLink), nil
	default:
		return nil, errors.New("invalid xray protocol")
	}
}

// SingboxReason reports why a parsed link should run on sing-box rather
// than xray-core, or "" when xray can carry it. Reasons:
//   - a transport xray-core removed (h2/http, h3),
//   - a Shadowsocks plugin or legacy stream cipher,
//   - VLESS or Trojan without TLS to a public server, which xray-core
//     refuses to build.
//
// Insecure TLS stays on xray: the GFW-knocker core honours allowInsecure.
func SingboxReason(p Protocol) string {
	switch v := p.(type) {
	case *Shadowsocks:
		if v.Plugin != "" {
			// Only move plugins sing-box implements; others fail on both
			// cores, and xray reports that clearly at build time.
			name, _, _ := strings.Cut(v.Plugin, ";")
			switch strings.TrimSpace(name) {
			case "obfs-local", "simple-obfs", "v2ray-plugin":
				return "shadowsocks plugin " + name
			}
			return ""
		}
		return v.xrayUnsupported()
	case *Vless:
		if v.mvless {
			return "" // sing-box has no mvless
		}
		ts := v.transport()
		if enc := strings.ToLower(v.Encryption); enc != "" && enc != "none" {
			// VLESS encryption is xray-only; sing-box would drop it.
			return removedTransport(&ts)
		}
		if reason := ts.plaintextReason(v.Address); reason != "" {
			return reason
		}
		return removedTransport(&ts)
	case *Trojan:
		ts := v.transport()
		if reason := ts.plaintextReason(v.Address); reason != "" {
			return reason
		}
		return removedTransport(&ts)
	case *Vmess:
		ts := v.transport()
		return removedTransport(&ts)
	}
	return ""
}

// removedTransport reports a transport only sing-box still implements.
func removedTransport(t *transportSpec) string {
	switch n := t.network(); n {
	case "h2", "http", "h3":
		return "transport " + n + " (removed from xray-core)"
	}
	return ""
}

// plaintextReason moves a link without TLS to a public server to sing-box,
// when sing-box has its transport. xray-core only allows that to private
// addresses (infra/conf validateOutboundTransportSecurity).
func (t *transportSpec) plaintextReason(address string) string {
	// sing-box would drop the finalmask; xray's refusal is the honest result.
	if t.security() != "none" || t.FinalMask != "" || !isPublicAddress(address) {
		return ""
	}
	switch t.network() {
	case "tcp", "raw":
		if t.httpObfs() {
			return ""
		}
	case "ws", "grpc", "httpupgrade":
	default:
		return ""
	}
	return "no TLS to a public server (refused by xray-core)"
}

// isPublicAddress matches xray-core's rule (requiresTransportSecurity): only
// RFC 1918, fc00::/7, loopback and link-local IPs and its private domain
// list are private. A missing address counts as public.
func isPublicAddress(address string) bool {
	if address == "" {
		return true
	}
	addr := xnet.ParseAddress(address)
	if addr.Family().IsIP() {
		ip := addr.IP()
		return !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast()
	}
	return !geodata.GetPrivateDomainMatcher().MatchAny(strings.TrimSuffix(strings.ToLower(addr.Domain()), "."))
}
