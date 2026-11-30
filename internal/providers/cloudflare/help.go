package cloudflare

import "github.com/gofika/polyctl/internal/app"

// The help texts several commands share. They follow "Writing help" in
// docs/development.md; docs/platforms/cloudflare.md has what they leave
// out.

// zoneArgHelp says what a <zone> argument takes.
const zoneArgHelp = `<zone> is a zone name (example.com) or a zone id. On a terminal, leave
it out to choose the zone from a list.`

// bucketArgHelp and bucketDomainArgHelp say what a terminal offers for the
// arguments of the r2 domain commands.
const (
	bucketArgHelp       = `On a terminal, leave <bucket> out to choose the bucket from a list.`
	bucketDomainArgHelp = `On a terminal, leave out <domain>, or <bucket> too, to choose from a
list.`
)

// help joins the paragraphs of the help of a command and ends it with the
// line that names the section of docs/platforms/cloudflare.md with the
// details ("" for the page as a whole).
func help(section string, paragraphs ...string) string {
	ref := "docs/platforms/cloudflare.md"
	if section != "" {
		ref += "#" + section
	}
	return app.HelpText(ref, paragraphs...)
}
