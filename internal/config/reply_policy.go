package config

import (
	"crypto/ed25519"
	"encoding/base64"
	"net/url"
	"path/filepath"
	"regexp"
)

// Host configuration only. No signing key or evidence path enters a sandbox.
type ReplyPolicy struct {
	TemplateID   string `toml:"approved_template_id"`
	KordHost     string `toml:"personal_kord_host"`
	Source       string `toml:"source"`
	Profile      string `toml:"profile"`
	Template     string `toml:"template"`
	Evidence     string `toml:"evidence"`
	IsolationKey string `toml:"isolation_public_key"`
	ReviewKey    string `toml:"review_public_key"`
}

func (p *ReplyPolicy) Valid() bool {
	if p == nil || (p.KordHost != "" && !replyDNS.MatchString(p.KordHost)) || p.Profile == "" || p.Source == "" || p.Template == "" || p.IsolationKey == p.ReviewKey ||
		!filepath.IsAbs(p.Evidence) || filepath.Clean(p.Evidence) != p.Evidence || p.Evidence == "/" {
		return false
	}
	for _, k := range []string{p.IsolationKey, p.ReviewKey} {
		b, err := base64.StdEncoding.Strict().DecodeString(k)
		if err != nil || len(b) != ed25519.PublicKeySize || base64.StdEncoding.EncodeToString(b) != k {
			return false
		}
	}
	return true
}

// Only exact system endpoints of the audited template, never workflow text.
var replyDNS = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?([.][a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*[.][a-z]{2,63}$`)

func (p *ReplyPolicy) Targets(base, mode string) []string {
	u, err := url.Parse(base)
	if p == nil || p.TemplateID == "" || err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || !replyDNS.MatchString(u.Hostname()) {
		return nil
	}
	switch mode {
	case "public_text":
		return []string{u.Hostname()}
	case "author_dm":
		if replyDNS.MatchString(p.KordHost) && p.KordHost != u.Hostname() {
			return []string{u.Hostname(), p.KordHost}
		}
	}
	return nil
}
