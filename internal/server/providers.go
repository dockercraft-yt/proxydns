package server

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"

	"proxydns/internal/httpx"
	"proxydns/internal/npm"
	"proxydns/internal/pihole"
	"proxydns/internal/provider"
)

// fieldRef links a setting key to its name in the settings API.
type fieldRef struct{ key, form string }

// connConfig holds the connection values of one backend.
type connConfig struct{ url, user, password, caPEM string }

// providerDef describes a selectable backend. Providers without an open
// function are announced in the UI but cannot be selected yet.
type providerDef struct {
	ID   string
	Name string

	url, user, password, ca fieldRef // user is optional (empty key)
	targetIP                bool     // needs the IP that new DNS records point to
	flushCache              bool     // DNS client implements provider.CacheFlusher

	openDNS   func(c connConfig, hc *http.Client) (provider.DNS, error)
	openProxy func(c connConfig, hc *http.Client) (provider.Proxy, error)
}

func (d *providerDef) available() bool { return d.openDNS != nil || d.openProxy != nil }

var dnsProviders = []*providerDef{
	{
		ID: "pihole", Name: "Pi-hole v6",
		url:      fieldRef{kPiholeURL, "piholeUrl"},
		password: fieldRef{kPiholePassword, "piholePassword"},
		ca:       fieldRef{kPiholeCA, "piholeCaPem"},
		// POST /api/action/restartdns restarts FTL (no API for a cache-only flush).
		flushCache: true,
		openDNS: func(c connConfig, hc *http.Client) (provider.DNS, error) {
			return pihole.New(c.url, c.password, hc)
		},
	},
	{ID: "adguard", Name: "AdGuard Home"},
	{ID: "technitium", Name: "Technitium"},
}

var proxyProviders = []*providerDef{
	{
		ID: "npm", Name: "Nginx Proxy Manager",
		url:      fieldRef{kNPMURL, "npmUrl"},
		user:     fieldRef{kNPMEmail, "npmEmail"},
		password: fieldRef{kNPMPassword, "npmPassword"},
		ca:       fieldRef{kNPMCA, "npmCaPem"},
		targetIP: true,
		openProxy: func(c connConfig, hc *http.Client) (provider.Proxy, error) {
			nc, err := npm.New(c.url, c.user, c.password, hc)
			if err != nil {
				return nil, err
			}
			return nc.AsProxy(), nil
		},
	},
	{ID: "npmplus", Name: "NPMplus"},
	{ID: "zoraxy", Name: "Zoraxy"},
}

// findProvider returns the selectable provider with the given ID or nil.
func findProvider(list []*providerDef, id string) *providerDef {
	for _, p := range list {
		if p.ID == id && p.available() {
			return p
		}
	}
	return nil
}

type providerDTO struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Available bool   `json:"available"`
	// CanFlushCache: the "flush DNS cache after changes" option applies.
	CanFlushCache bool `json:"canFlushCache"`
}

func providerDTOs(list []*providerDef) []providerDTO {
	out := make([]providerDTO, 0, len(list))
	for _, p := range list {
		out = append(out, providerDTO{ID: p.ID, Name: p.Name, Available: p.available(), CanFlushCache: p.flushCache})
	}
	return out
}

// ---- clients -----------------------------------------------------------------

// httpClient verifies that the connection values are complete and returns a
// hardened HTTP client for them.
func (d *providerDef) httpClient(c connConfig) (*http.Client, error) {
	if c.url == "" || c.password == "" || (d.user.key != "" && c.user == "") {
		return nil, errNotConfigured
	}
	return httpx.NewClient(c.caPEM, backendTimeout)
}

func (d *providerDef) dns(c connConfig) (provider.DNS, error) {
	hc, err := d.httpClient(c)
	if err != nil {
		return nil, err
	}
	return d.openDNS(c, hc)
}

func (d *providerDef) proxy(c connConfig) (provider.Proxy, error) {
	hc, err := d.httpClient(c)
	if err != nil {
		return nil, err
	}
	return d.openProxy(c, hc)
}

// storedConn loads the stored connection values of a provider.
func (s *Server) storedConn(d *providerDef, st *appSettings) (connConfig, error) {
	pw, err := s.store.Secret(d.password.key)
	if err != nil {
		return connConfig{}, err
	}
	return connConfig{url: st.plain[d.url.key], user: st.plain[d.user.key], password: pw, caPEM: st.plain[d.ca.key]}, nil
}

// dnsClient returns a client for the selected DNS provider.
func (s *Server) dnsClient(st *appSettings) (provider.DNS, error) {
	d := findProvider(dnsProviders, st.DNSProvider)
	if d == nil {
		return nil, errNotConfigured
	}
	c, err := s.storedConn(d, st)
	if err != nil {
		return nil, err
	}
	return d.dns(c)
}

// proxyClient returns a client for the selected proxy provider.
func (s *Server) proxyClient(st *appSettings) (provider.Proxy, error) {
	d := findProvider(proxyProviders, st.ProxyProvider)
	if d == nil {
		return nil, errNotConfigured
	}
	c, err := s.storedConn(d, st)
	if err != nil {
		return nil, err
	}
	return d.proxy(c)
}

// ---- connection check ----------------------------------------------------------

// countDNS logs in and returns the number of DNS records.
func countDNS(ctx context.Context, c provider.DNS) (int, error) {
	defer c.Logout(context.Background())
	list, err := c.ListHosts(ctx)
	return len(list), err
}

// countProxy logs in and returns the number of proxy hosts.
func countProxy(ctx context.Context, c provider.Proxy) (int, error) {
	list, err := c.ListHosts(ctx)
	return len(list), err
}

// backendCheck is the result of the connection check of one backend.
type backendCheck struct {
	Kind     string   `json:"kind"` // "dns" or "proxy"
	Provider string   `json:"provider"`
	OK       bool     `json:"ok"`
	Count    int      `json:"count"`
	Code     string   `json:"code,omitempty"`
	Detail   string   `json:"detail,omitempty"`
	Fields   []string `json:"fields"` // form fields to highlight
}

// checkBackends tests the selected DNS and proxy provider with the submitted
// settings (stored secrets are used where the form left a secret unchanged).
// The result always contains the DNS check first, then the proxy check. The
// provider selection must have been validated before.
func (s *Server) checkBackends(ctx context.Context, in *settingsUpdate) ([]*backendCheck, error) {
	ctx, cancel := context.WithTimeout(ctx, backendTimeout)
	defer cancel()

	dns := findProvider(dnsProviders, in.DNSProvider)
	proxy := findProvider(proxyProviders, in.ProxyProvider)
	if dns == nil || proxy == nil {
		return nil, errNotConfigured
	}
	jobs := []struct {
		kind string
		def  *providerDef
		run  func(connConfig) (int, error)
	}{
		{"dns", dns, func(c connConfig) (int, error) {
			client, err := dns.dns(c)
			if err != nil {
				return 0, err
			}
			return countDNS(ctx, client)
		}},
		{"proxy", proxy, func(c connConfig) (int, error) {
			client, err := proxy.proxy(c)
			if err != nil {
				return 0, err
			}
			return countProxy(ctx, client)
		}},
	}

	// Read all stored secrets before starting any connection.
	st, err := s.loadSettings()
	if err != nil {
		return nil, err
	}
	conns := make([]connConfig, len(jobs))
	for i, j := range jobs {
		c, err := s.submittedConn(j.def, in)
		if err != nil {
			return nil, err
		}
		conns[i] = c
	}

	results := make([]*backendCheck, len(jobs))
	var wg sync.WaitGroup
	for i, j := range jobs {
		res := &backendCheck{Kind: j.kind, Provider: j.def.ID, Fields: []string{}}
		results[i] = res
		if missing := j.def.missingFields(conns[i], in.NPMTargetIP); len(missing) > 0 {
			res.Code, res.Fields = "required_missing", missing
			continue
		}
		if in.secrets()[j.def.password.key] == nil &&
			(!sameURL(conns[i].url, st.plain[j.def.url.key]) || !samePEM(conns[i].caPEM, st.plain[j.def.ca.key])) {
			// Never send a stored password to a new target or trust a new CA
			// with it: a hijacked admin session could otherwise leak it.
			res.Code, res.Fields = "password_reentry_required", []string{j.def.password.form}
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			n, err := j.run(conns[i])
			if err != nil {
				res.Code, res.Detail = backendErrorCode(j.def.ID, err)
				res.Fields = j.def.suspectFields(err)
				return
			}
			res.OK, res.Count = true, n
		}()
	}
	wg.Wait()
	return results, nil
}

// sameURL reports whether two base URLs point to the same target.
func sameURL(a, b string) bool {
	na, errA := httpx.NormalizeBaseURL(a)
	nb, errB := httpx.NormalizeBaseURL(b)
	return errA == nil && errB == nil && na == nb
}

// samePEM compares PEM texts; browsers may change line endings.
func samePEM(a, b string) bool {
	norm := func(s string) string { return strings.TrimSpace(strings.ReplaceAll(s, "\r\n", "\n")) }
	return norm(a) == norm(b)
}

// submittedConn returns the submitted connection values of a provider.
func (s *Server) submittedConn(d *providerDef, in *settingsUpdate) (connConfig, error) {
	plain := in.plain()
	c := connConfig{url: plain[d.url.key], user: plain[d.user.key], caPEM: plain[d.ca.key]}
	if p := in.secrets()[d.password.key]; p != nil {
		c.password = *p
		return c, nil
	}
	var err error
	c.password, err = s.store.Secret(d.password.key)
	return c, err
}

// missingFields returns the form names of empty required values.
func (d *providerDef) missingFields(c connConfig, targetIP string) []string {
	out := []string{}
	if c.url == "" {
		out = append(out, d.url.form)
	}
	if d.user.key != "" && c.user == "" {
		out = append(out, d.user.form)
	}
	if c.password == "" {
		out = append(out, d.password.form)
	}
	if d.targetIP && targetIP == "" {
		out = append(out, "npmTargetIp")
	}
	return out
}

// suspectFields returns the form fields most likely responsible for an error.
func (d *providerDef) suspectFields(err error) []string {
	switch {
	case errors.Is(err, provider.ErrAuth):
		if d.user.key != "" {
			return []string{d.user.form, d.password.form}
		}
		return []string{d.password.form}
	case errors.Is(err, provider.Err2FA):
		return []string{d.user.form}
	case errors.Is(err, httpx.ErrNotHTTPS):
		return []string{d.url.form}
	}
	fields := []string{d.url.form}
	if strings.Contains(strings.ToLower(err.Error()), "certificate") {
		fields = append(fields, d.ca.form)
	}
	return fields
}

// ---- errors --------------------------------------------------------------------

// backendErrorCode maps backend errors to stable error codes.
func backendErrorCode(backend string, err error) (code, detail string) {
	switch {
	case errors.Is(err, errNotConfigured):
		return backend + "_not_configured", ""
	case errors.Is(err, provider.ErrAuth):
		return backend + "_auth_failed", err.Error()
	case errors.Is(err, provider.Err2FA):
		return backend + "_2fa_enabled", ""
	case errors.Is(err, httpx.ErrNotHTTPS):
		return "https_required", ""
	}
	return backend + "_error", err.Error()
}

func writeBackendError(w http.ResponseWriter, backend string, err error) {
	status := http.StatusBadGateway
	if errors.Is(err, errNotConfigured) {
		status = http.StatusConflict
	}
	code, detail := backendErrorCode(backend, err)
	if detail == "" {
		writeError(w, status, code)
		return
	}
	writeError(w, status, code, detail)
}
