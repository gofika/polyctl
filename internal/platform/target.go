package platform

// Target says where something is or was done: the login, the account (or
// Google Cloud project) of it that holds the thing and, where it matters,
// its region or zone. It is the target of a change report in json and yaml,
// and its String is how every message names the place, in the words of the
// heading line of a list (docs/development.md, "Naming the account").
// Runtime.Locate of the app package fills in what is known of the account.
type Target struct {
	Platform ID     `json:"platform" yaml:"platform"`
	Profile  string `json:"profile" yaml:"profile"`
	// Project is the Google Cloud project.
	Project string `json:"project,omitempty" yaml:"project,omitempty"`
	// Account is the id of the account that holds the thing, "" when it is
	// not known. One login can cover several.
	Account string `json:"account,omitempty" yaml:"account,omitempty"`
	// AccountName is the name of the account where the platform has one: a
	// Cloudflare account, the profile of the AWS files or of the aliyun CLI
	// that reaches it.
	AccountName string `json:"account_name,omitempty" yaml:"account_name,omitempty"`
	// ShowID says the name alone does not tell which account it is (another
	// account of the login has the same one, or it is the name of a local
	// profile): String adds the id.
	ShowID bool `json:"-" yaml:"-"`

	Region string `json:"region,omitempty" yaml:"region,omitempty"`
	Zone   string `json:"zone,omitempty" yaml:"zone,omitempty"`
	Domain string `json:"domain,omitempty" yaml:"domain,omitempty"`
}

// Login is the login alone, "cloudflare/default": the identifier of flags,
// config keys and of a message about the login as a whole. A target of
// several logins has no profile: it is the platform alone.
func (t Target) Login() string {
	if t.Profile == "" {
		return string(t.Platform)
	}
	return string(t.Platform) + "/" + t.Profile
}

// AccountLabel names the account: "Acme", "prod (123456789012)", or its id
// when it has no name; "" when the account is not known.
func (t Target) AccountLabel() string {
	o := Owner{ID: t.Account, Name: t.AccountName}
	if t.ShowID {
		return o.Full()
	}
	return o.String()
}

// Holder names the account with its noun, "account Acme" or "project p1";
// "" when neither is known.
func (t Target) Holder() string {
	if a := t.AccountLabel(); a != "" {
		return "account " + a
	}
	if t.Project != "" {
		return "project " + t.Project
	}
	return ""
}

// String names the place: "cloudflare/default, account Acme",
// "aws/ops, account prod (123456789012), region ap-east-1", "gcp/lab,
// project p1". What is not known is left out. The domain is not part of it:
// a message names what it is about itself.
func (t Target) String() string {
	if t.Platform == "" && t.Profile == "" {
		return ""
	}
	s := t.Login()
	if h := t.Holder(); h != "" {
		s += ", " + h
	}
	if t.Region != "" {
		s += ", region " + t.Region
	}
	if t.Zone != "" {
		s += ", zone " + t.Zone
	}
	return s
}

// Via is the place as the end of a message: "via cloudflare/default,
// account Acme"; "" for no place.
func (t Target) Via() string {
	if s := t.String(); s != "" {
		return "via " + s
	}
	return ""
}

// WithOwner returns t with the account o: the project of a Google Cloud
// login, the account of any other.
func (t Target) WithOwner(o Owner) Target {
	if t.Platform == GCP {
		t.Project = o.ID
		return t
	}
	t.Account, t.AccountName = o.ID, o.Name
	return t
}

// Owner is the account of a platform that holds a resource: its id and,
// where the platform has one, its name. For Google Cloud it is the project.
type Owner struct{ ID, Name string }

// String is the name of the account, else its id.
func (o Owner) String() string {
	if o.Name != "" {
		return o.Name
	}
	return o.ID
}

// Full is the name with the id, "Acme (acc1)", for where the id has to be
// there: in the candidates of an ambiguity, or for a name that several
// accounts have.
func (o Owner) Full() string {
	if o.Name == "" || o.ID == "" || o.Name == o.ID {
		return o.String()
	}
	return o.Name + " (" + o.ID + ")"
}

// Held is the part of the json and yaml of a command that says which login
// and which account (or project) of it the thing was read or changed
// through. A result type embeds it, with `yaml:",inline"`.
type Held struct {
	Profile     string `json:"profile" yaml:"profile"`
	Project     string `json:"project,omitempty" yaml:"project,omitempty"`
	Account     string `json:"account,omitempty" yaml:"account,omitempty"`
	AccountName string `json:"account_name,omitempty" yaml:"account_name,omitempty"`
}

// Held is the login and the account of t for a result.
func (t Target) Held() Held {
	return Held{Profile: t.Profile, Project: t.Project, Account: t.Account, AccountName: t.AccountName}
}

// HeldZone is a DNS zone with the login and the account it is in, as the
// commands print it.
type HeldZone struct {
	*Zone `yaml:",inline"`
	Held  `yaml:",inline"`
}

// HeldZones are the rows of a list of zones, held being the login and the
// account of each.
func HeldZones(zones []Zone, held []Held) []HeldZone {
	rows := make([]HeldZone, len(zones))
	for i := range zones {
		rows[i] = HeldZone{Zone: &zones[i], Held: held[i]}
	}
	return rows
}

// HeldDomain is a registered domain with the login and the account it is
// in, as the commands print it.
type HeldDomain struct {
	*Domain `yaml:",inline"`
	Held    `yaml:",inline"`
}
