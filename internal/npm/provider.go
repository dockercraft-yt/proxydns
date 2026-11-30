package npm

import (
	"context"
	"strings"

	"proxydns/internal/provider"
)

// proxyAdapter exposes a Client through the neutral provider.Proxy interface.
type proxyAdapter struct{ c *Client }

// AsProxy wraps the client as a provider.Proxy.
func (c *Client) AsProxy() provider.Proxy { return proxyAdapter{c} }

func certName(c Certificate) string {
	if c.NiceName != "" {
		return c.NiceName
	}
	return strings.Join(c.DomainNames, ", ")
}

func (a proxyAdapter) Login(ctx context.Context) error { return a.c.Login(ctx) }

func (a proxyAdapter) ListHosts(ctx context.Context) ([]provider.ProxyHost, error) {
	list, err := a.c.ListProxyHosts(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]provider.ProxyHost, 0, len(list))
	for _, p := range list {
		h := provider.ProxyHost{
			ID:            int(p.ID),
			Domains:       p.DomainNames,
			ForwardScheme: p.ForwardScheme,
			ForwardHost:   p.ForwardHost,
			ForwardPort:   int(p.ForwardPort),
			SSLForced:     bool(p.SSLForced),
			HTTP2:         bool(p.HTTP2Support),
			HSTS:          bool(p.HSTSEnabled),
			Websocket:     bool(p.AllowWebsocketUpgrade),
			BlockExploits: bool(p.BlockExploits),
			Caching:       bool(p.CachingEnabled),
			Enabled:       bool(p.Enabled),
		}
		if p.Certificate != nil && p.CertificateID > 0 {
			h.Certificate = certName(*p.Certificate)
		}
		if p.AccessList != nil && p.AccessListID > 0 {
			h.AccessList = p.AccessList.Name
		}
		out = append(out, h)
	}
	return out, nil
}

func (a proxyAdapter) ListCertificates(ctx context.Context) ([]provider.Certificate, error) {
	list, err := a.c.ListCertificates(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]provider.Certificate, 0, len(list))
	for _, c := range list {
		out = append(out, provider.Certificate{ID: int(c.ID), Name: certName(c), Expires: c.ExpiresOn})
	}
	return out, nil
}

func (a proxyAdapter) ListAccessLists(ctx context.Context) ([]provider.AccessList, error) {
	list, err := a.c.ListAccessLists(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]provider.AccessList, 0, len(list))
	for _, l := range list {
		out = append(out, provider.AccessList{ID: int(l.ID), Name: l.Name})
	}
	return out, nil
}

func (a proxyAdapter) CreateHost(ctx context.Context, in provider.ProxyHostInput) (int, error) {
	locs := make([]Location, 0, len(in.Locations))
	for _, l := range in.Locations {
		locs = append(locs, Location{
			Path:           l.Path,
			ForwardScheme:  l.ForwardScheme,
			ForwardHost:    l.ForwardHost,
			ForwardPort:    l.ForwardPort,
			AdvancedConfig: l.AdvancedConfig,
		})
	}
	created, err := a.c.CreateProxyHost(ctx, ProxyHostInput{
		DomainNames:           []string{in.Domain},
		ForwardScheme:         in.ForwardScheme,
		ForwardHost:           in.ForwardHost,
		ForwardPort:           in.ForwardPort,
		CertificateID:         in.CertificateID,
		SSLForced:             in.SSLForced,
		HSTSEnabled:           in.HSTS,
		HSTSSubdomains:        in.HSTSSubdomains,
		HTTP2Support:          in.HTTP2,
		BlockExploits:         in.BlockExploits,
		CachingEnabled:        in.Caching,
		AllowWebsocketUpgrade: in.Websocket,
		AccessListID:          in.AccessListID,
		AdvancedConfig:        in.AdvancedConfig,
		Locations:             locs,
		Meta:                  map[string]any{"letsencrypt_agree": false, "dns_challenge": false},
	})
	if err != nil {
		return 0, err
	}
	return int(created.ID), nil
}
