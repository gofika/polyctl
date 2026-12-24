package aws

import "github.com/gofika/polyctl/internal/app"

// The help texts several commands share. They follow "Writing help" in
// docs/development.md; docs/platforms/aws.md has what they leave out.

// The sections of docs/platforms/aws.md the help of the EC2 commands
// points to.
const (
	docInstances      = "ec2-instances"
	docKeyPairs       = "ec2-key-pairs"
	docSecurityGroups = "ec2-security-groups"
	docVolumes        = "ebs-volumes-and-snapshots"
	docAccounts       = "accounts"
)

// help joins the paragraphs of the help of a command and ends it with the
// line that names the section of docs/platforms/aws.md with the details
// ("" for the page as a whole).
func help(section string, paragraphs ...string) string {
	ref := "docs/platforms/aws.md"
	if section != "" {
		ref += "#" + section
	}
	return app.HelpText(ref, paragraphs...)
}

// instanceArgHelp says what the <name|id> of an instance command takes.
const instanceArgHelp = `<name|id> is the Name tag or the id of the instance; polyctl finds its
account and region itself. On a terminal, leave it out to choose the
instance from a list.`

// instanceSizeHelp says what --type of instance create and resize takes.
const instanceSizeHelp = `--type is an instance type (c6a.xlarge) or a size such as 2H4G: 2 vCPUs
and 4 GiB of memory, which polyctl resolves to a type of that shape.`

// volumeArgHelp says what the <vol-id|name> of a volume command takes.
const volumeArgHelp = `<vol-id|name> is the id or the Name tag of the volume. A name is looked
for in your default region, or in --region. On a terminal, leave it out
to choose the volume from a list.`

// sgArgHelp says what the <sg-id|name> of a security group command takes.
const sgArgHelp = `<sg-id|name> is the id or the name of the group. A name is looked for in
--vpc, else in the VPC of defaults.aws.vpc_id, else in every VPC of the
region. On a terminal, leave it out to choose the group from a list.`

// sgRuleHelp is the form of a --rule of the security group commands.
const sgRuleHelp = `Rules:
  A rule is <protocol>:<port>:<source>, such as tcp:443:0.0.0.0/0.
    protocol  tcp, udp, icmp or all
    port      a port (443), a range (8000-8999), a name (ssh, http,
              https, mysql, postgres, rdp, ...) or all
    source    a CIDR (10.0.0.0/8, ::/0), a single address, or the id
              of a security group of the account`

// confirmHelp is the two sections of a command that asks before it acts:
// shown is what a terminal shows and asks, in lines indented two spaces.
func confirmHelp(shown string) string {
	return "On a terminal:\n" + shown + "\n\nIn scripts:\n  --yes is required (exit code 2 without it)."
}

// regionListHelp is the paragraph of a list command that shows the local
// inventory for the default region: what are the things it lists, and
// asks names what reads from AWS instead ("--region always asks").
func regionListHelp(what, asks string) string {
	return app.HelpFill("The " + what + " come from the local inventory while it is fresh; --refresh reads them from AWS again. " + asks + " AWS.")
}

// The descriptions of the --region flag the EC2 commands share.
const (
	instanceRegionFlag = "look for the instance in this region only, in every enabled account of every profile"
	volumeRegionFlag   = "region of the volume; needed for a name outside your default region"
	sgRegionFlag       = "region of the group, instead of your default region"
	listRegionFlag     = "region to list, instead of your default region"
	listRegionsFlag    = "region to list instead of your default region, or all for every region"
)

// The sections of docs/platforms/aws.md the help of the other commands
// points to.
const (
	docRoute53       = "route-53-and-route-53-domains"
	docELB           = "elastic-load-balancing-v2"
	docLoadBalancers = "load-balancers"
	docTargetGroups  = "target-groups-and-listeners"
	docACM           = "certificate-manager-acm"
	docRDS           = "rds-database-instances"
	docCloudFront    = "cloudfront"
)

// zoneArgHelp says what the <zone> of a Route 53 command takes.
const zoneArgHelp = `<zone> is the name of the hosted zone (example.com) or its id. On a
terminal, leave it out to choose the zone from a list.`

// readLiveHelp is the sentence of a command that reads what it shows from
// AWS every time, and from the local inventory only with --offline.
const readLiveHelp = `This is read from AWS every time; --offline shows what the local inventory
holds instead.`

// setIdentifierHelp is the paragraph of the record commands about the
// routing-policy sets of Route 53.
const setIdentifierHelp = `Routing-policy sets (weighted, latency, failover, geolocation) share a
name and type: --set-identifier <id> says which one you mean. Without it
you choose from a list on a terminal; in scripts it is exit code 5.`

// setIdentifierFlag is the description of --set-identifier.
const setIdentifierFlag = "set identifier of a routing-policy record set (weighted, latency, failover, ...)"

// lbRefHelp says how a load balancer is named, and lbArgHelp adds what a
// terminal offers when it is left out.
const (
	lbRefHelp = `The load balancer is named by its name, its ARN or its DNS name; polyctl
finds its account and region itself.`
	lbArgHelp = lbRefHelp + ` On a terminal, leave it out to
choose the load balancer from a list.`
)

// tgArgHelp says what the <name|arn> of a target group command takes.
const tgArgHelp = `<name|arn> is the name or the ARN of the target group. A name is looked
for in your default region, or in --region. On a terminal, leave it out
to choose the target group from a list.`

// listenerArgHelp says what the <listener-arn|lb:port> of a listener
// command takes.
const listenerArgHelp = `<listener-arn|lb:port> is the ARN of the listener, or its load balancer
and port, such as site-lb:443. On a terminal, leave it out to choose the
load balancer, then the listener.`

// changeFlagHelp is the two sections of an update command that asks what
// to change when no flag says it: asked is what a terminal asks, in lines
// indented two spaces.
func changeFlagHelp(asked string) string {
	return "On a terminal:\n" + asked + "\n\nIn scripts:\n  One of these flags is required (exit code 2 without one)."
}

// The descriptions of the flags the load balancer commands share.
const (
	lbRegionFlag       = "look for the load balancer in this region only, in every enabled account of every profile"
	tgRegionFlag       = "region of the target group, instead of your default region"
	elbProtocolValues  = "TCP|TLS|UDP|TCP_UDP|HTTP|HTTPS"
	healthProtocolFlag = "protocol of the health check: TCP|HTTP|HTTPS"
	healthIntervalFlag = "seconds between health checks, 5 to 300"
)

// elbProtocolsHelp lists the protocols of a listener or target group.
const elbProtocolsHelp = "TCP, TLS, UDP, TCP_UDP, HTTP or HTTPS"

// certRegionHelp says where a command that makes a certificate puts it.
const certRegionHelp = `The certificate goes to your default region, or to --region. CloudFront
needs a certificate of us-east-1, a load balancer one of its own region.`

// The descriptions of the flags the certificate commands share.
const (
	certRegionFlag  = "region of the certificate, instead of your default region"
	certKeyTypeHint = "comma-separated (default: EC_secp384r1,EC_prime256v1,RSA_2048)"
)

// noneOf names what an empty list has none of: "matching volumes" when a
// filter was given, "volumes" otherwise.
func noneOf(many string, filtered bool) string {
	if filtered {
		return "matching " + many
	}
	return many
}

// dbArgHelp says what the <id|endpoint-dns> of an RDS command takes.
const dbArgHelp = `<id|endpoint-dns> is the identifier of the instance or the DNS name of
its endpoint; polyctl finds its account and region itself. On a
terminal, leave it out to choose the instance from a list.`

// dbRestartHelp says why a stopped RDS instance does not stay stopped.
const dbRestartHelp = `AWS starts a stopped instance again after 7 days. To keep one stopped,
run "rds instance ensure <id> --state stopped" every day, from cron.`

// distRefHelp says how a distribution is named, and distArgHelp adds what a
// terminal offers when it is left out.
const (
	distRefHelp = `<name> is an alias of the distribution (www.example.com), its
d111111abcdef8.cloudfront.net domain, its id or its ARN; polyctl finds
its account itself.`
	distArgHelp = distRefHelp + ` On a terminal, leave it out to choose the
distribution from a list.`
)
