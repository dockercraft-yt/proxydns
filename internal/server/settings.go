package server

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"proxydns/internal/httpx"
)

// Setting keys.
const (
	kPiholeURL        = "pihole.url"
	kPiholePassword   = "pihole.password" // secret
	kPiholeCA         = "pihole.ca_pem"
	kNPMURL           = "npm.url"
	kNPMEmail         = "npm.email"
	kNPMPassword      = "npm.password" // secret
	kNPMCA            = "npm.ca_pem"
	kNPMTargetIP      = "npm.target_ip"
	kAllowedDomains   = "entries.allowed_domains"
	kOIDCEnabled      = "oidc.enabled"
	kOIDCIssuer       = "oidc.issuer"
	kOIDCClientID     = "oidc.client_id"
	kOIDCClientSecret = "oidc.client_secret" // #nosec G101 -- settings key name, the secret itself is stored encrypted
	kOIDCRedirectURL  = "oidc.redirect_url"  // #nosec G101 -- settings key name, not a credential
	kOIDCButtonLabel  = "oidc.button_label"
	kDNSProvider      = "dns.provider"
	kProxyProvider    = "proxy.provider"
	// kDNSFlushCache is "true" if the DNS server's cache is flushed after a
	// record change (Pi-hole: restarts FTL, DNS is down for a few seconds).
	kDNSFlushCache = "dns.flush_cache"
	// kVerified is "true" once the DNS and proxy settings were saved after a
	// successful connection check. Without it the app stays in setup mode.
	kVerified = "setup.verified"
)

const backendTimeout = 30 * time.Second

// appSettings is the non-secret part of the configuration.
type appSettings struct {
	DNSProvider     string // "" until selected in the setup wizard
	ProxyProvider   string
	NPMTargetIP     string // proxy IP that new DNS records point to
	AllowedDomains  []string
	DNSFlushCache   bool
	OIDCEnabled     bool
	OIDCIssuer      string
	OIDCClientID    string
	OIDCRedirectURL string
	OIDCButtonLabel string
	Verified        bool

	plain map[string]string // all non-secret settings by key
}

func (s *Server) loadSettings() (*appSettings, error) {
	m, err := s.store.Settings()
	if err != nil {
		return nil, err
	}
	allowed, _ := parseDomainList(m[kAllowedDomains])
	st := &appSettings{
		DNSProvider:     m[kDNSProvider],
		ProxyProvider:   m[kProxyProvider],
		NPMTargetIP:     m[kNPMTargetIP],
		AllowedDomains:  allowed,
		DNSFlushCache:   m[kDNSFlushCache] == "true",
		OIDCEnabled:     m[kOIDCEnabled] == "true",
		OIDCIssuer:      m[kOIDCIssuer],
		OIDCClientID:    m[kOIDCClientID],
		OIDCRedirectURL: m[kOIDCRedirectURL],
		OIDCButtonLabel: m[kOIDCButtonLabel],
		Verified:        m[kVerified] == "true",
		plain:           m,
	}
	// Installations from before the provider selection used Pi-hole and NPM.
	if st.Verified {
		if st.DNSProvider == "" {
			st.DNSProvider = "pihole"
		}
		if st.ProxyProvider == "" {
			st.ProxyProvider = "npm"
		}
	}
	return st, nil
}

var errNotConfigured = errors.New("not configured")

// backendsConfigured reports whether a DNS and a proxy provider are selected
// and all their required settings are stored. Until then the application is in
// setup mode: only auth, account and settings endpoints are usable.
func (s *Server) backendsConfigured() (bool, error) {
	st, err := s.loadSettings()
	if err != nil || !st.Verified {
		return false, err
	}
	for _, d := range []*providerDef{
		findProvider(dnsProviders, st.DNSProvider),
		findProvider(proxyProviders, st.ProxyProvider),
	} {
		if d == nil || st.plain[d.url.key] == "" ||
			(d.user.key != "" && st.plain[d.user.key] == "") ||
			(d.targetIP && st.NPMTargetIP == "") {
			return false, nil
		}
		ok, err := s.store.HasSecret(d.password.key)
		if err != nil || !ok {
			return false, err
		}
	}
	return true, nil
}

type settingsDTO struct {
	DNSProviders        []providerDTO `json:"dnsProviders"`
	ProxyProviders      []providerDTO `json:"proxyProviders"`
	DNSProvider         string        `json:"dnsProvider"`
	ProxyProvider       string        `json:"proxyProvider"`
	PiholeURL           string        `json:"piholeUrl"`
	PiholePasswordSet   bool          `json:"piholePasswordSet"`
	PiholeCA            string        `json:"piholeCaPem"`
	NPMURL              string        `json:"npmUrl"`
	NPMEmail            string        `json:"npmEmail"`
	NPMPasswordSet      bool          `json:"npmPasswordSet"`
	NPMCA               string        `json:"npmCaPem"`
	NPMTargetIP         string        `json:"npmTargetIp"`
	AllowedDomains      string        `json:"allowedDomains"`
	DNSFlushCache       bool          `json:"dnsFlushCache"`
	OIDCAvailable       bool          `json:"oidcAvailable"`
	OIDCEnabled         bool          `json:"oidcEnabled"`
	OIDCIssuer          string        `json:"oidcIssuer"`
	OIDCClientID        string        `json:"oidcClientId"`
	OIDCClientSecretSet bool          `json:"oidcClientSecretSet"`
	OIDCRedirectURL     string        `json:"oidcRedirectUrl"`
	OIDCButtonLabel     string        `json:"oidcButtonLabel"`
}

func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request, a *authCtx) {
	st, err := s.loadSettings()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	dto := settingsDTO{
		DNSProviders:    providerDTOs(dnsProviders),
		ProxyProviders:  providerDTOs(proxyProviders),
		DNSProvider:     st.DNSProvider,
		ProxyProvider:   st.ProxyProvider,
		PiholeURL:       st.plain[kPiholeURL],
		PiholeCA:        st.plain[kPiholeCA],
		NPMURL:          st.plain[kNPMURL],
		NPMEmail:        st.plain[kNPMEmail],
		NPMCA:           st.plain[kNPMCA],
		NPMTargetIP:     st.NPMTargetIP,
		AllowedDomains:  strings.Join(st.AllowedDomains, ", "),
		DNSFlushCache:   st.DNSFlushCache,
		OIDCAvailable:   !s.desktop(),
		OIDCEnabled:     st.OIDCEnabled,
		OIDCIssuer:      st.OIDCIssuer,
		OIDCClientID:    st.OIDCClientID,
		OIDCRedirectURL: st.OIDCRedirectURL,
		OIDCButtonLabel: st.OIDCButtonLabel,
	}
	dto.PiholePasswordSet, _ = s.store.HasSecret(kPiholePassword)
	dto.NPMPasswordSet, _ = s.store.HasSecret(kNPMPassword)
	dto.OIDCClientSecretSet, _ = s.store.HasSecret(kOIDCClientSecret)
	writeJSON(w, http.StatusOK, dto)
}

type settingsUpdate struct {
	DNSProvider      string  `json:"dnsProvider"`
	ProxyProvider    string  `json:"proxyProvider"`
	PiholeURL        string  `json:"piholeUrl"`
	PiholePassword   *string `json:"piholePassword"`
	PiholeCA         string  `json:"piholeCaPem"`
	NPMURL           string  `json:"npmUrl"`
	NPMEmail         string  `json:"npmEmail"`
	NPMPassword      *string `json:"npmPassword"`
	NPMCA            string  `json:"npmCaPem"`
	NPMTargetIP      string  `json:"npmTargetIp"`
	AllowedDomains   string  `json:"allowedDomains"`
	DNSFlushCache    bool    `json:"dnsFlushCache"`
	OIDCEnabled      bool    `json:"oidcEnabled"`
	OIDCIssuer       string  `json:"oidcIssuer"`
	OIDCClientID     string  `json:"oidcClientId"`
	OIDCClientSecret *string `json:"oidcClientSecret"`
	OIDCRedirectURL  string  `json:"oidcRedirectUrl"`
	OIDCButtonLabel  string  `json:"oidcButtonLabel"`
}

// normalize trims all values. Copy & paste often adds a space or newline.
func (in *settingsUpdate) normalize() {
	for _, p := range []*string{
		&in.PiholeURL, &in.PiholeCA, &in.NPMURL, &in.NPMEmail, &in.NPMCA, &in.NPMTargetIP,
		&in.OIDCIssuer, &in.OIDCClientID, &in.OIDCRedirectURL, &in.OIDCButtonLabel,
		in.PiholePassword, in.NPMPassword, in.OIDCClientSecret,
	} {
		if p != nil {
			*p = strings.TrimSpace(*p)
		}
	}
}

// plain returns the submitted non-secret provider settings by key.
func (in *settingsUpdate) plain() map[string]string {
	return map[string]string{
		kPiholeURL: in.PiholeURL,
		kPiholeCA:  in.PiholeCA,
		kNPMURL:    in.NPMURL,
		kNPMEmail:  in.NPMEmail,
		kNPMCA:     in.NPMCA,
	}
}

// secrets returns the submitted provider secrets by key (nil = unchanged).
func (in *settingsUpdate) secrets() map[string]*string {
	return map[string]*string{
		kPiholePassword: in.PiholePassword,
		kNPMPassword:    in.NPMPassword,
	}
}

// readSettings decodes, normalises and validates a settings request. It writes
// the error response itself and returns false on failure.
func (s *Server) readSettings(w http.ResponseWriter, r *http.Request, in *settingsUpdate) bool {
	if !decodeJSON(w, r, in) {
		return false
	}
	in.normalize()
	if code, field := s.validateSettings(in); code != "" {
		writeError(w, http.StatusBadRequest, code, field)
		return false
	}
	return true
}

// handleCheckSettings tests the selected providers with the submitted values
// without storing anything (last step of the setup wizard).
func (s *Server) handleCheckSettings(w http.ResponseWriter, r *http.Request, a *authCtx) {
	var in settingsUpdate
	if !s.readSettings(w, r, &in) {
		return
	}
	checks, err := s.checkBackends(r.Context(), &in)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	ok, details := summarizeChecks(checks)
	s.audit(r, a.user, "settings_test", "", ok, details)
	writeJSON(w, http.StatusOK, map[string]any{"ok": ok, "checks": checks})
}

// summarizeChecks reports whether all checks passed and an audit text.
func summarizeChecks(checks []*backendCheck) (bool, string) {
	ok := true
	parts := []string{}
	for _, c := range checks {
		state := "ok"
		if !c.OK {
			ok, state = false, c.Code
		}
		parts = append(parts, c.Provider+": "+state)
	}
	return ok, strings.Join(parts, ", ")
}

func (s *Server) handleSaveSettings(w http.ResponseWriter, r *http.Request, a *authCtx) {
	var in settingsUpdate
	if !s.readSettings(w, r, &in) {
		return
	}
	allowed, _ := parseDomainList(in.AllowedDomains)

	s.settingsMu.Lock()
	defer s.settingsMu.Unlock()

	// The stored client secret belongs to the stored issuer: never send it to
	// a new one. Also applies while OIDC is disabled (it can be enabled later).
	if in.OIDCClientSecret == nil && in.OIDCIssuer != "" {
		st, err := s.loadSettings()
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal")
			return
		}
		stored, err := s.store.HasSecret(kOIDCClientSecret)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal")
			return
		}
		if stored && in.OIDCIssuer != st.OIDCIssuer {
			s.audit(r, a.user, "settings_update", "", false, "OIDC issuer changed without client secret")
			writeError(w, http.StatusBadRequest, "oidc_secret_reentry_required", "oidcClientSecret")
			return
		}
	}

	// The selected providers must be reachable with the submitted values before
	// anything is stored (a working configuration cannot be saved broken).
	checks, err := s.checkBackends(r.Context(), &in)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	if ok, details := summarizeChecks(checks); !ok {
		s.audit(r, a.user, "settings_update", "", false, "connection check failed: "+details)
		writeJSON(w, http.StatusUnprocessableEntity, settingsCheckError{Error: "settings_check_failed", Checks: checks})
		return
	}

	oidcEnabled := "false"
	if in.OIDCEnabled && !s.desktop() {
		oidcEnabled = "true"
	}
	flushCache := "false"
	if in.DNSFlushCache && findProvider(dnsProviders, in.DNSProvider).flushCache {
		flushCache = "true"
	}
	plain := map[string]string{
		kDNSFlushCache:   flushCache,
		kDNSProvider:     in.DNSProvider,
		kProxyProvider:   in.ProxyProvider,
		kNPMTargetIP:     in.NPMTargetIP,
		kAllowedDomains:  strings.Join(allowed, ","),
		kOIDCEnabled:     oidcEnabled,
		kOIDCIssuer:      in.OIDCIssuer,
		kOIDCClientID:    in.OIDCClientID,
		kOIDCRedirectURL: in.OIDCRedirectURL,
		kOIDCButtonLabel: in.OIDCButtonLabel,
		kVerified:        "true",
	}
	secrets := map[string]*string{kOIDCClientSecret: in.OIDCClientSecret}
	// Only the checked providers are stored.
	inPlain, inSecrets := in.plain(), in.secrets()
	for _, d := range []*providerDef{
		findProvider(dnsProviders, in.DNSProvider),
		findProvider(proxyProviders, in.ProxyProvider),
	} {
		for _, f := range []fieldRef{d.url, d.user, d.ca} {
			if f.key != "" {
				plain[f.key] = inPlain[f.key]
			}
		}
		secrets[d.password.key] = inSecrets[d.password.key]
	}
	// Connection data of providers that are no longer selected is removed.
	removed := []string{}
	for _, d := range slices.Concat(dnsProviders, proxyProviders) {
		if d.password.key == "" || d.ID == in.DNSProvider || d.ID == in.ProxyProvider {
			continue
		}
		had, err := s.store.HasSecret(d.password.key)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal")
			return
		}
		if had {
			removed = append(removed, d.ID)
		}
		empty := ""
		secrets[d.password.key] = &empty
		for _, f := range []fieldRef{d.url, d.user, d.ca} {
			if f.key != "" {
				plain[f.key] = ""
			}
		}
	}
	if err := s.store.SaveSettings(plain, secrets); err != nil {
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	s.oidc.reset()

	changedSecrets := []string{}
	for k, v := range secrets {
		if v != nil && *v != "" {
			changedSecrets = append(changedSecrets, k)
		}
	}
	s.audit(r, a.user, "settings_update", "", true, "providers: "+in.DNSProvider+" + "+in.ProxyProvider+"; flush DNS cache: "+flushCache+"; secrets changed: "+strings.Join(changedSecrets, ", "))
	if len(removed) > 0 {
		s.audit(r, a.user, "settings_update", "", true, "credentials removed: "+strings.Join(removed, ", "))
	}
	configured, _ := s.backendsConfigured()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true, "configured": configured})
}

type settingsCheckError struct {
	Error  string          `json:"error"`
	Checks []*backendCheck `json:"checks"`
}

// validateSettings returns an error code and the offending field.
func (s *Server) validateSettings(in *settingsUpdate) (string, string) {
	if findProvider(dnsProviders, in.DNSProvider) == nil {
		return "invalid_provider", "dnsProvider"
	}
	if findProvider(proxyProviders, in.ProxyProvider) == nil {
		return "invalid_provider", "proxyProvider"
	}
	for _, f := range []struct{ name, val string }{{"piholeUrl", in.PiholeURL}, {"npmUrl", in.NPMURL}} {
		if f.val == "" {
			continue
		}
		if _, err := httpx.NormalizeBaseURL(f.val); err != nil {
			if errors.Is(err, httpx.ErrNotHTTPS) {
				return "https_required", f.name
			}
			return "invalid_url", f.name
		}
	}
	for _, f := range []struct{ name, val string }{{"piholeCaPem", in.PiholeCA}, {"npmCaPem", in.NPMCA}} {
		if err := httpx.ValidateCAPEM(f.val); err != nil {
			return "invalid_ca_pem", f.name
		}
	}
	if in.NPMTargetIP != "" && net.ParseIP(in.NPMTargetIP) == nil {
		return "invalid_ip", "npmTargetIp"
	}
	if in.NPMEmail != "" && validateEmail(in.NPMEmail) != "" {
		return "invalid_email", "npmEmail"
	}
	if _, code := parseDomainList(in.AllowedDomains); code != "" {
		return code, "allowedDomains"
	}
	for _, p := range []*string{in.PiholePassword, in.NPMPassword, in.OIDCClientSecret} {
		if p != nil && (len(*p) > 1024 || containsControl(*p)) {
			return "invalid_secret", ""
		}
	}
	if len(in.OIDCButtonLabel) > 64 || containsControl(in.OIDCButtonLabel) {
		return "invalid_label", "oidcButtonLabel"
	}
	if in.OIDCEnabled && !s.desktop() {
		if in.OIDCIssuer == "" || in.OIDCClientID == "" || in.OIDCRedirectURL == "" {
			return "oidc_incomplete", ""
		}
		for _, f := range []struct{ name, val string }{{"oidcIssuer", in.OIDCIssuer}, {"oidcRedirectUrl", in.OIDCRedirectURL}} {
			u, err := url.Parse(f.val)
			if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil {
				return "invalid_url", f.name
			}
		}
		if !strings.HasSuffix(strings.TrimRight(in.OIDCRedirectURL, "/"), "/api/auth/oidc/callback") {
			return "invalid_redirect_url", "oidcRedirectUrl"
		}
	}
	return "", ""
}

// handleTestSettings tests the stored connection of a selected provider or oidc.
func (s *Server) handleTestSettings(w http.ResponseWriter, r *http.Request, a *authCtx) {
	st, err := s.loadSettings()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), backendTimeout)
	defer cancel()

	target := r.PathValue("target")
	result := map[string]any{"ok": true}
	switch {
	case target == "oidc" && !s.desktop():
		if _, err := s.oidc.client(ctx, s, st); err != nil {
			writeError(w, http.StatusBadGateway, "oidc_error", err.Error())
			return
		}
	case target != "" && target == st.DNSProvider:
		n := 0
		c, err := s.dnsClient(st)
		if err == nil {
			n, err = countDNS(ctx, c)
		}
		if err != nil {
			writeBackendError(w, target, err)
			return
		}
		result["count"] = n
	case target != "" && target == st.ProxyProvider:
		n := 0
		c, err := s.proxyClient(st)
		if err == nil {
			n, err = countProxy(ctx, c)
		}
		if err != nil {
			writeBackendError(w, target, err)
			return
		}
		result["count"] = n
	default:
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	s.audit(r, a.user, "settings_test", target, true, "")
	writeJSON(w, http.StatusOK, result)
}
