package core

// OrgContext is what the operator says about the organisation the gateway
// protects: its own domains, the people worth impersonating, the partners
// and services it really deals with, and how things are done. Plugins use
// it to tell a real request from an imitation.
//
// It is operator data, not message data, but it still reaches a language
// model and the UI, so the gateway bounds and cleans it before use (see
// internal/orgctx). Plugins get it through Message.Org, shared between
// messages: never modify it.
type OrgContext struct {
	Name       string         `json:"name" yaml:"name"`
	Domains    []string       `json:"domains" yaml:"domains"`
	People     []OrgPerson    `json:"people" yaml:"people"`
	Partners   []OrgPartner   `json:"partners" yaml:"partners"`
	Services   []OrgService   `json:"services" yaml:"services"`
	Procedures []OrgProcedure `json:"procedures" yaml:"procedures"`
	Notes      string         `json:"notes" yaml:"notes"`
	// TrustedDomains are domains (each covering its subdomains) whose mail
	// is trusted when it passes DMARC aligned with one of them: wording
	// checks and the LLM are skipped, rules about dangerous content still
	// apply. Links to them are not counted by link-reputation rules. See
	// docs/architecture.md, "Trusted domains". Never a reason to lower a
	// score.
	TrustedDomains []string `json:"trusted_domains" yaml:"trusted_domains"`
	// Revision identifies the content, so that plugins can rebuild what
	// they derive from it only when it changes. Set by the gateway.
	Revision string `json:"-" yaml:"-"`
}

// OrgPerson is someone whose name an impersonator would use.
type OrgPerson struct {
	Name    string `json:"name" yaml:"name"`
	Address string `json:"address" yaml:"address"`
	Role    string `json:"role" yaml:"role"`
}

// OrgPartner is a supplier or customer the organisation exchanges mail with.
type OrgPartner struct {
	Name    string   `json:"name" yaml:"name"`
	Domains []string `json:"domains" yaml:"domains"`
}

// OrgService is a legitimate place where staff sign in or that sends them
// mail: identity provider, webmail, HR system, file sharing.
type OrgService struct {
	Name    string   `json:"name" yaml:"name"`
	Domains []string `json:"domains" yaml:"domains"`
	Note    string   `json:"note" yaml:"note"`
}

// OrgProcedure says in free text how something is really done (password
// resets, payments, changes of bank details).
type OrgProcedure struct {
	Topic string `json:"topic" yaml:"topic"`
	Text  string `json:"text" yaml:"text"`
}

// IsEmpty reports whether the context says nothing.
func (o *OrgContext) IsEmpty() bool {
	return o == nil || (o.Name == "" && len(o.Domains) == 0 && len(o.People) == 0 && len(o.Partners) == 0 &&
		len(o.Services) == 0 && len(o.Procedures) == 0 && o.Notes == "" && len(o.TrustedDomains) == 0)
}
