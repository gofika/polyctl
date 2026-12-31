package gcp

import (
	"strings"

	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/app"
)

// The help texts several commands share. They follow "Writing help" in
// docs/development.md; docs/platforms/gcp.md has what they leave out.

// The sections of docs/platforms/gcp.md the help of the commands points
// to.
const (
	docProjects         = "projects"
	docCommon           = "common-behaviour"
	docDNS              = "cloud-dns"
	docInstances        = "instances"
	docInstancePower    = "get-start-stop-reboot"
	docInstanceUpdate   = "update"
	docCreate           = "create"
	docResize           = "resize"
	docDelete           = "delete"
	docFirewall         = "firewall-rules"
	docNetworks         = "networks-and-subnetworks"
	docCertificates     = "ssl-certificates"
	docLBCert           = "load-balancer-cert-set"
	docLoadBalancers    = "load-balancers"
	docLBEnsure         = "ensure"
	docLBInspect        = "list-get-delete"
	docComponents       = "components"
	docDisks            = "disks-and-snapshots"
	docSnapshots        = "snapshots"
	docSchedules        = "snapshot-schedules"
	docAttach           = "attach-disk-detach-disk"
	docMetadata         = "metadata"
	docSerial           = "serial-output"
	docAddressPromote   = "address-promote"
	docAddresses        = "static-addresses"
	docReinstall        = "reinstall"
	docSSH              = "ssh"
	docInstanceFirewall = "firewall"
	docNIC              = "nic-update"
	docSQL              = "cloud-sql"
	docSQLBackups       = "backups"
	docSQLUpdate        = "sql-instance-update"
	docSQLCreate        = "sql-instance-create"
	docSQLResize        = "sql-instance-resize"
	docSQLFlag          = "sql-flag"
	docSQLRestore       = "sql-instance-restore"
	docSQLDelete        = "sql-instance-delete"
	docSQLPower         = "sql-instance-stop-start"
	docSQLDatabases     = "sql-database"
	docSQLDisk          = "sql-disk"
	docSQLUsers         = "sql-user"
	docSQLOperations    = "sql-operation"
	docRedis            = "memorystore-for-redis"
	docBackupCheck      = "backup-check"
)

// help joins the paragraphs of the help of a command and ends it with the
// line that names the section of docs/platforms/gcp.md with the details
// ("" for the page as a whole).
func help(section string, paragraphs ...string) string {
	ref := "docs/platforms/gcp.md"
	if section != "" {
		ref += "#" + section
	}
	return app.HelpText(ref, paragraphs...)
}

// readLiveHelp is the sentence of a command that reads what it shows from
// Google Cloud every time.
const readLiveHelp = "This is read from Google Cloud every time."

// inventoryHelp is the paragraph of a list that shows what the local
// inventory holds: what are the things it lists.
func inventoryHelp(what string) string { return app.InventoryHelp(what, "Google Cloud") }

// sameNameHelp and sameZoneHelp are the paragraphs of every command that
// finds a resource by its name: what happens to a name that is held more
// than once. noteSameName adds them, the first below compute, the second
// below dns, where it also says what <zone> takes.
const (
	sameNameHelp = `A name found in several projects, zones or regions is asked about on a
terminal. In scripts it is exit code 5: the error names the flags that
tell them apart, such as --project <id>.`
	sameZoneHelp = `<zone> is the managed zone name (example-zone), the DNS name
(example.com) or the zone id, <project>/<managed zone>. A name that
several zones answer to is asked about on a terminal. In scripts it is
exit code 5: pass --project <id> or the zone id.`
)

// zonePickHelp says what a terminal offers for a missing <zone>.
const zonePickHelp = "On a terminal, leave <zone> out to choose the zone from a list."

// addParagraph adds a paragraph to the help of a command, before the line
// that names the docs.
func addParagraph(c *cobra.Command, paragraph string) {
	if at := strings.LastIndex(c.Long, "\n\nDetails: "); at >= 0 {
		c.Long = c.Long[:at] + "\n\n" + paragraph + c.Long[at:]
		return
	}
	if c.Long == "" {
		c.Long = c.Short + "."
	}
	c.Long += "\n\n" + paragraph
}

// confirmHelp is the two sections of a command that asks before it acts:
// shown is what a terminal shows and asks, in lines indented two spaces.
func confirmHelp(shown string) string {
	return "On a terminal:\n" + shown + "\n\nIn scripts:\n  --yes is required (exit code 2 without it)."
}

// indented fills a sentence as the lines of a section of help: indented
// two spaces.
func indented(text string) string {
	return "  " + strings.ReplaceAll(app.HelpFill(text), "\n", "\n  ")
}

// instanceArgHelp says what the <name|id> of an instance command takes.
const instanceArgHelp = `<name|id> is the name or the numeric id of the instance; polyctl finds
its account, project and zone itself. On a terminal, leave it out to
choose the instance from a list.`

// instanceZoneFlag is the description of the --zone of the commands that
// take an instance.
const instanceZoneFlag = "zone of the instance; with it the instance is read live, so a new one is found too"

// diskArgHelp says what the <disk> of a disk command takes.
const diskArgHelp = `<disk> is the name of the disk; polyctl finds its account, project and
zone itself, and --zone pins the zone. On a terminal, leave it out to
choose the disk from a list.`

// diskZoneFlag is the description of the --zone of the commands that take
// a disk.
const diskZoneFlag = "zone of the disk; without it every zone is searched"

// machineSizeHelp says what --machine-type of instance resize takes.
const machineSizeHelp = `--machine-type is a machine type (e2-standard-8) or a size such as 4H8G:
4 vCPUs and 8 GiB of memory, which polyctl resolves to an E2 type of that
shape.`

// ruleArgHelp says what the <name> of a firewall command takes.
const ruleArgHelp = `<name> is the name of the rule. On a terminal, leave it out to choose
the rule from a list.`

// ruleHelp is the section of the firewall commands about the flags that
// make a rule.
const ruleHelp = `Rules:
  --allow <protocol>[:<ports>]  what the rule allows (repeatable)
  --deny <protocol>[:<ports>]   or what it denies
      protocol  tcp, udp, icmp or all
      ports     tcp and udp only: 80,443, 8000-8100 or a name (ssh)
  --direction ingress|egress    the traffic instances receive or send
  --source-range <cidr>         where it comes from; ingress needs one
  --destination-range <cidr>    where it goes; egress needs one
  --target-tag <tag>            only instances with this tag (else all)
  --priority <n>                lower numbers win, and deny wins a tie
  With both ranges, the rule covers traffic between the two alone. The
  address of an instance is its internal one.`

// certArgHelp says what the <name> of an SSL certificate command takes.
const certArgHelp = `<name> is the name of the certificate; --region or --global says which
one when several scopes have that name. On a terminal, leave it out to
choose the certificate from a list.`

// The descriptions of the flags that name the files of a certificate.
const (
	certFileFlag = "PEM file of the certificate chain, leaf first (fullchain.pem); @- reads stdin"
	keyFileFlag  = "PEM file of the unencrypted private key; @- reads stdin"
)

// lbNameHelp says what the name of a load balancer is.
const lbNameHelp = `A load balancer is named by the polyctl-lb label of its forwarding rule,
else by its URL map, else by the forwarding rule.`

// lbArgHelp says what the argument of a load balancer command takes: arg
// is how the usage line writes it.
func lbArgHelp(arg string) string {
	return arg + ` is the name of the load balancer or of one of its forwarding
rules; --region or --global says which one when both scopes have that
name. On a terminal, leave it out to choose the load balancer from a list.`
}

// The descriptions of the --timeout of the commands that wait for
// deletions and for the steps of a resize.
const (
	deleteTimeoutFlag = "upper bound of the wait for each deletion, as a duration such as 90s or 10m"
	stepTimeoutFlag   = "upper bound of each wait, as a duration such as 90s or 10m"
)

// listedOS are the values of --os the help lists: supportedOS without the
// second spelling of a system.
func listedOS() []string {
	var out []string
	for _, name := range supportedOS {
		if name != "alma" {
			out = append(out, name)
		}
	}
	return out
}
