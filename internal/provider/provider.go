// Package provider defines the backend-neutral interfaces and types shared by
// all DNS servers and reverse proxies that ProxyDNS Manager can manage.
package provider

import (
	"context"
	"errors"
)

var (
	// ErrAuth is returned (wrapped) when a backend rejects the credentials.
	ErrAuth = errors.New("authentication failed")
	// Err2FA is returned (wrapped) when the backend user has 2FA enabled,
	// which API logins cannot handle.
	Err2FA = errors.New("user has two-factor authentication enabled")
)

// HostRecord is one local DNS record: an IP and its host names.
type HostRecord struct {
	IP        string
	Hostnames []string
}

// DNS manages local DNS records. Every Login must be paired with a Logout.
type DNS interface {
	Login(ctx context.Context) error
	Logout(ctx context.Context)
	ListHosts(ctx context.Context) ([]HostRecord, error)
	AddHost(ctx context.Context, ip, domain string) error
	DeleteHost(ctx context.Context, ip, domain string) error
}

// CacheFlusher is implemented by DNS servers that keep answers they cached
// before a record was added (e.g. a negative NXDOMAIN answer from upstream).
// FlushCache is called after records were added or removed so new records are
// answered consistently for all query types.
type CacheFlusher interface {
	FlushCache(ctx context.Context) error
}

// Certificate is a TLS certificate managed by the proxy.
type Certificate struct {
	ID      int
	Name    string
	Expires string
}

// AccessList is an access list managed by the proxy.
type AccessList struct {
	ID   int
	Name string
}

// ProxyHost is an existing proxy host. Certificate and AccessList are display
// names and empty if none is assigned.
type ProxyHost struct {
	ID            int
	Domains       []string
	ForwardScheme string
	ForwardHost   string
	ForwardPort   int
	Certificate   string
	AccessList    string
	SSLForced     bool
	HTTP2         bool
	HSTS          bool
	Websocket     bool
	BlockExploits bool
	Caching       bool
	Enabled       bool
}

// Location is a custom location of a new proxy host.
type Location struct {
	Path           string
	ForwardScheme  string
	ForwardHost    string
	ForwardPort    int
	AdvancedConfig string
}

// ProxyHostInput describes a proxy host to create.
type ProxyHostInput struct {
	Domain         string
	ForwardScheme  string
	ForwardHost    string
	ForwardPort    int
	CertificateID  int
	AccessListID   int
	SSLForced      bool
	HTTP2          bool
	HSTS           bool
	HSTSSubdomains bool
	Websocket      bool
	BlockExploits  bool
	Caching        bool
	AdvancedConfig string
	Locations      []Location
}

// Proxy manages the proxy hosts of a reverse proxy.
type Proxy interface {
	Login(ctx context.Context) error
	ListHosts(ctx context.Context) ([]ProxyHost, error)
	ListCertificates(ctx context.Context) ([]Certificate, error)
	ListAccessLists(ctx context.Context) ([]AccessList, error)
	// CreateHost creates a proxy host and returns its ID.
	CreateHost(ctx context.Context, in ProxyHostInput) (int, error)
}
