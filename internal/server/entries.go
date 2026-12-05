package server

import (
	"context"
	"encoding/json"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"proxydns/internal/provider"
)

// ---- listing ---------------------------------------------------------------

type proxyDTO struct {
	ID            int    `json:"id"`
	ForwardScheme string `json:"forwardScheme"`
	ForwardHost   string `json:"forwardHost"`
	ForwardPort   int    `json:"forwardPort"`
	Certificate   string `json:"certificate"`
	AccessList    string `json:"accessList"`
	SSLForced     bool   `json:"sslForced"`
	HTTP2         bool   `json:"http2"`
	HSTS          bool   `json:"hsts"`
	Websocket     bool   `json:"websocket"`
	BlockExploits bool   `json:"blockExploits"`
	Caching       bool   `json:"caching"`
	Enabled       bool   `json:"enabled"`
}

type entryDTO struct {
	Domain      string    `json:"domain"`
	DNSIPs      []string  `json:"dnsIps"`
	PointsToNPM bool      `json:"pointsToNpm"`
	Proxy       *proxyDTO `json:"proxy,omitempty"`
}

func (s *Server) handleListEntries(w http.ResponseWriter, r *http.Request, a *authCtx) {
	st, err := s.loadSettings()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), backendTimeout)
	defer cancel()

	var (
		wg       sync.WaitGroup
		hosts    []provider.HostRecord
		proxies  []provider.ProxyHost
		dnsErr   error
		proxyErr error
	)
	wg.Add(2)
	go func() { // #nosec G118 -- the Logout below deliberately outlives the request context
		defer wg.Done()
		dc, err := s.dnsClient(st)
		if err != nil {
			dnsErr = err
			return
		}
		defer dc.Logout(context.Background()) // log out even if the request was cancelled
		hosts, dnsErr = dc.ListHosts(ctx)
	}()
	go func() {
		defer wg.Done()
		pc, err := s.proxyClient(st)
		if err != nil {
			proxyErr = err
			return
		}
		proxies, proxyErr = pc.ListHosts(ctx)
	}()
	wg.Wait()

	byDomain := map[string]*entryDTO{}
	get := func(d string) *entryDTO {
		d = strings.ToLower(d)
		e, ok := byDomain[d]
		if !ok {
			e = &entryDTO{Domain: d, DNSIPs: []string{}}
			byDomain[d] = e
		}
		return e
	}
	for _, h := range hosts {
		for _, name := range h.Hostnames {
			e := get(name)
			e.DNSIPs = append(e.DNSIPs, h.IP)
			if h.IP == st.NPMTargetIP {
				e.PointsToNPM = true
			}
		}
	}
	for _, p := range proxies {
		dto := &proxyDTO{
			ID:            p.ID,
			ForwardScheme: p.ForwardScheme,
			ForwardHost:   p.ForwardHost,
			ForwardPort:   p.ForwardPort,
			Certificate:   p.Certificate,
			AccessList:    p.AccessList,
			SSLForced:     p.SSLForced,
			HTTP2:         p.HTTP2,
			HSTS:          p.HSTS,
			Websocket:     p.Websocket,
			BlockExploits: p.BlockExploits,
			Caching:       p.Caching,
			Enabled:       p.Enabled,
		}
		for _, d := range p.Domains {
			get(d).Proxy = dto
		}
	}
	entries := make([]*entryDTO, 0, len(byDomain))
	for _, e := range byDomain {
		entries = append(entries, e)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Domain < entries[j].Domain })

	resp := map[string]any{
		"entries": entries, "targetIp": st.NPMTargetIP,
		"dnsProvider": st.DNSProvider, "proxyProvider": st.ProxyProvider,
	}
	errs := map[string]map[string]string{}
	if dnsErr != nil {
		errs[st.DNSProvider] = backendErrorInfo(st.DNSProvider, dnsErr)
	}
	if proxyErr != nil {
		errs[st.ProxyProvider] = backendErrorInfo(st.ProxyProvider, proxyErr)
	}
	if len(errs) > 0 {
		resp["errors"] = errs
	}
	writeJSON(w, http.StatusOK, resp)
}

func backendErrorInfo(backend string, err error) map[string]string {
	code, detail := backendErrorCode(backend, err)
	info := map[string]string{"code": code}
	if detail != "" {
		info["detail"] = detail
	}
	return info
}

// ---- options for the creation form ----------------------------------------

type optionDTO struct {
	ID      int    `json:"id"`
	Name    string `json:"name"`
	Expires string `json:"expires,omitempty"`
}

func (s *Server) handleEntryOptions(w http.ResponseWriter, r *http.Request, a *authCtx) {
	st, err := s.loadSettings()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), backendTimeout)
	defer cancel()
	pc, err := s.proxyClient(st)
	if err != nil {
		writeBackendError(w, st.ProxyProvider, err)
		return
	}
	certs, err := pc.ListCertificates(ctx)
	if err != nil {
		writeBackendError(w, st.ProxyProvider, err)
		return
	}
	lists, err := pc.ListAccessLists(ctx)
	if err != nil {
		writeBackendError(w, st.ProxyProvider, err)
		return
	}
	certOpts := make([]optionDTO, 0, len(certs))
	for _, c := range certs {
		certOpts = append(certOpts, optionDTO{ID: c.ID, Name: c.Name, Expires: c.Expires})
	}
	listOpts := make([]optionDTO, 0, len(lists))
	for _, l := range lists {
		listOpts = append(listOpts, optionDTO{ID: l.ID, Name: l.Name})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"certificates":   certOpts,
		"accessLists":    listOpts,
		"targetIp":       st.NPMTargetIP,
		"allowedDomains": st.AllowedDomains,
		"dnsProvider":    st.DNSProvider,
		"proxyProvider":  st.ProxyProvider,
		"canAdvanced":    a.user.IsAdmin(),
	})
}

// ---- creation ---------------------------------------------------------------

type locationInput struct {
	Path           string `json:"path"`
	ForwardScheme  string `json:"forwardScheme"`
	ForwardHost    string `json:"forwardHost"`
	ForwardPort    int    `json:"forwardPort"`
	AdvancedConfig string `json:"advancedConfig"`
}

type entryInput struct {
	Domain         string          `json:"domain"`
	ForwardScheme  string          `json:"forwardScheme"`
	ForwardHost    string          `json:"forwardHost"`
	ForwardPort    int             `json:"forwardPort"`
	CertificateID  int             `json:"certificateId"`
	SSLForced      bool            `json:"sslForced"`
	HTTP2Support   bool            `json:"http2Support"`
	HSTSEnabled    bool            `json:"hstsEnabled"`
	HSTSSubdomains bool            `json:"hstsSubdomains"`
	BlockExploits  bool            `json:"blockExploits"`
	CachingEnabled bool            `json:"cachingEnabled"`
	Websocket      bool            `json:"websocket"`
	AccessListID   int             `json:"accessListId"`
	AdvancedConfig string          `json:"advancedConfig"`
	Locations      []locationInput `json:"locations"`
}

// validateEntry normalises and validates the input. It returns an error code
// and the offending field.
func validateEntry(in *entryInput, isAdmin bool, allowed []string) (string, string) {
	d, ok := normalizeDomain(in.Domain)
	if !ok {
		return "invalid_domain", "domain"
	}
	in.Domain = d
	if !domainAllowed(d, allowed) {
		return "domain_not_allowed", "domain"
	}
	if in.ForwardScheme != "http" && in.ForwardScheme != "https" {
		return "invalid_scheme", "forwardScheme"
	}
	in.ForwardHost = strings.TrimSpace(in.ForwardHost)
	if !validHost(in.ForwardHost) {
		return "invalid_host", "forwardHost"
	}
	if in.ForwardPort < 1 || in.ForwardPort > 65535 {
		return "invalid_port", "forwardPort"
	}
	if in.CertificateID < 0 || in.AccessListID < 0 {
		return "invalid_option", ""
	}
	if in.CertificateID == 0 {
		// Without certificate these options are meaningless and NPM would
		// produce a broken config.
		in.SSLForced, in.HTTP2Support, in.HSTSEnabled, in.HSTSSubdomains = false, false, false, false
	}
	if !in.HSTSEnabled {
		in.HSTSSubdomains = false
	}
	if in.AdvancedConfig != "" {
		if !isAdmin {
			return "advanced_admin_only", "advancedConfig"
		}
		if len(in.AdvancedConfig) > maxAdvancedLen || containsControl(in.AdvancedConfig) {
			return "invalid_advanced", "advancedConfig"
		}
	}
	if len(in.Locations) > maxLocations {
		return "too_many_locations", "locations"
	}
	seen := map[string]bool{}
	for i := range in.Locations {
		l := &in.Locations[i]
		l.Path = strings.TrimSpace(l.Path)
		l.ForwardHost = strings.TrimSpace(l.ForwardHost)
		if !pathRe.MatchString(l.Path) || len(l.Path) > 256 || seen[l.Path] {
			return "invalid_location_path", "locations"
		}
		seen[l.Path] = true
		if l.ForwardScheme != "http" && l.ForwardScheme != "https" {
			return "invalid_scheme", "locations"
		}
		if !validHost(l.ForwardHost) {
			return "invalid_host", "locations"
		}
		if l.ForwardPort < 1 || l.ForwardPort > 65535 {
			return "invalid_port", "locations"
		}
		if l.AdvancedConfig != "" {
			if !isAdmin {
				return "advanced_admin_only", "locations"
			}
			if len(l.AdvancedConfig) > maxAdvancedLen || containsControl(l.AdvancedConfig) {
				return "invalid_advanced", "locations"
			}
		}
	}
	return "", ""
}

func (in *entryInput) toProxyHost() provider.ProxyHostInput {
	locs := make([]provider.Location, 0, len(in.Locations))
	for _, l := range in.Locations {
		locs = append(locs, provider.Location(l))
	}
	return provider.ProxyHostInput{
		Domain:         in.Domain,
		ForwardScheme:  in.ForwardScheme,
		ForwardHost:    in.ForwardHost,
		ForwardPort:    in.ForwardPort,
		CertificateID:  in.CertificateID,
		AccessListID:   in.AccessListID,
		SSLForced:      in.SSLForced,
		HTTP2:          in.HTTP2Support,
		HSTS:           in.HSTSEnabled,
		HSTSSubdomains: in.HSTSSubdomains,
		Websocket:      in.Websocket,
		BlockExploits:  in.BlockExploits,
		Caching:        in.CachingEnabled,
		AdvancedConfig: in.AdvancedConfig,
		Locations:      locs,
	}
}

// auditDetails summarises the options without any sensitive values.
func (in *entryInput) auditDetails(ip string) string {
	d := map[string]any{
		"dns":         ip,
		"forward":     in.ForwardScheme + "://" + in.ForwardHost + ":" + strconv.Itoa(in.ForwardPort),
		"certificate": in.CertificateID,
		"accessList":  in.AccessListID,
		"sslForced":   in.SSLForced,
		"http2":       in.HTTP2Support,
		"hsts":        in.HSTSEnabled,
		"websocket":   in.Websocket,
		"blockExpl":   in.BlockExploits,
		"caching":     in.CachingEnabled,
		"locations":   len(in.Locations),
		"advanced":    in.AdvancedConfig != "",
	}
	b, _ := json.Marshal(d)
	return string(b)
}

func (s *Server) handleCreateEntry(w http.ResponseWriter, r *http.Request, a *authCtx) {
	var in entryInput
	if !decodeJSON(w, r, &in) {
		return
	}
	st, err := s.loadSettings()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	if st.NPMTargetIP == "" {
		writeError(w, http.StatusConflict, "target_ip_not_configured")
		return
	}
	if code, field := validateEntry(&in, a.user.IsAdmin(), st.AllowedDomains); code != "" {
		writeError(w, http.StatusBadRequest, code, field)
		return
	}

	// Only one creation at a time: the duplicate check and the creation must
	// not interleave with another request.
	s.entryMu.Lock()
	defer s.entryMu.Unlock()

	// Not bound to the request context: a client disconnect must not leave
	// a half-created entry without rollback.
	ctx, cancel := context.WithTimeout(context.Background(), 2*backendTimeout)
	defer cancel()

	dc, err := s.dnsClient(st)
	if err != nil {
		writeBackendError(w, st.DNSProvider, err)
		return
	}
	pc, err := s.proxyClient(st)
	if err != nil {
		writeBackendError(w, st.ProxyProvider, err)
		return
	}
	// Log in to both systems before changing anything.
	if err := dc.Login(ctx); err != nil {
		writeBackendError(w, st.DNSProvider, err)
		return
	}
	defer dc.Logout(context.Background())
	if err := pc.Login(ctx); err != nil {
		writeBackendError(w, st.ProxyProvider, err)
		return
	}

	hosts, err := dc.ListHosts(ctx)
	if err != nil {
		writeBackendError(w, st.DNSProvider, err)
		return
	}
	for _, h := range hosts {
		for _, name := range h.Hostnames {
			if strings.EqualFold(name, in.Domain) {
				writeError(w, http.StatusConflict, "dns_exists", h.IP)
				return
			}
		}
	}
	proxies, err := pc.ListHosts(ctx)
	if err != nil {
		writeBackendError(w, st.ProxyProvider, err)
		return
	}
	for _, p := range proxies {
		for _, d := range p.Domains {
			if strings.EqualFold(d, in.Domain) {
				writeError(w, http.StatusConflict, "proxy_exists")
				return
			}
		}
	}

	details := in.auditDetails(st.NPMTargetIP)

	// Step 1: DNS record.
	if err := dc.AddHost(ctx, st.NPMTargetIP, in.Domain); err != nil {
		s.audit(r, a.user, "entry_create", in.Domain, false, st.DNSProvider+": "+err.Error())
		writeBackendError(w, st.DNSProvider, err)
		return
	}

	// Step 2: proxy host; roll back step 1 on failure.
	proxyID, err := pc.CreateHost(ctx, in.toProxyHost())
	if err != nil {
		rbCtx, rbCancel := context.WithTimeout(context.Background(), backendTimeout)
		defer rbCancel()
		rbErr := dc.DeleteHost(rbCtx, st.NPMTargetIP, in.Domain)
		if rbErr != nil {
			s.audit(r, a.user, "entry_create", in.Domain, false, st.ProxyProvider+": "+err.Error()+"; ROLLBACK FAILED: "+rbErr.Error())
			s.log.Error("rollback of DNS record failed", "domain", in.Domain, "err", rbErr)
			writeError(w, http.StatusBadGateway, "rollback_failed", err.Error()+" / "+rbErr.Error())
			return
		}
		if st.DNSFlushCache {
			_ = s.flushDNSCache(rbCtx, dc, in.Domain) // failure is logged; the rollback itself succeeded
		}
		s.audit(r, a.user, "entry_create", in.Domain, false, st.ProxyProvider+": "+err.Error()+"; DNS record rolled back")
		writeBackendError(w, st.ProxyProvider, err)
		return
	}

	res := map[string]any{
		"domain":  in.Domain,
		"proxyId": proxyID,
		"dnsIp":   st.NPMTargetIP,
		"created": time.Now().Unix(),
	}
	// dnsCacheFlushed is only reported for DNS servers that can flush; false
	// lets the UI warn that a previously queried name may resolve late.
	if _, ok := dc.(provider.CacheFlusher); ok {
		flushed := false
		if st.DNSFlushCache {
			if ferr := s.flushDNSCache(ctx, dc, in.Domain); ferr != nil {
				details += "; " + st.DNSProvider + " cache flush failed: " + ferr.Error()
			} else {
				flushed = true
				details += "; " + st.DNSProvider + " cache flushed"
			}
		}
		res["dnsCacheFlushed"] = flushed
	}
	s.audit(r, a.user, "entry_create", in.Domain, true, details)
	writeJSON(w, http.StatusCreated, res)
}

// flushDNSCache asks the DNS server to drop cached answers after a record was
// added or removed, if it supports that (provider.CacheFlusher). Callers only
// use it when the "flush DNS cache" setting is on (Pi-hole restarts FTL). Without it a
// negative answer cached before the record existed can hide it for up to the
// upstream negative TTL. A failure is only logged: the record itself is fine.
func (s *Server) flushDNSCache(ctx context.Context, dc provider.DNS, domain string) error {
	f, ok := dc.(provider.CacheFlusher)
	if !ok {
		return nil
	}
	if err := f.FlushCache(ctx); err != nil {
		s.log.Warn("flushing the DNS cache failed", "domain", domain, "err", err)
		return err
	}
	return nil
}
