package aliyun

import "github.com/gofika/polyctl/internal/app"

// The help texts several commands share. They follow "Writing help" in
// docs/development.md; docs/platforms/aliyun.md has what they leave out.

// The sections of docs/platforms/aliyun.md the help of the commands points
// to.
const (
	docDNS       = "dns-and-domains"
	docInstances = "ecs-instances"
	docSG        = "security-groups"
	docKeyPairs  = "key-pairs"
	docImages    = "images"
	docVPC       = "vpcs-and-vswitches"
	docEIP       = "elastic-ip-addresses"
	docALB       = "application-load-balancer-alb"
	docCAS       = "certificates-cas"
)

// help joins the paragraphs of the help of a command and ends it with the
// line that names the section of docs/platforms/aliyun.md with the details
// ("" for the page as a whole).
func help(section string, paragraphs ...string) string {
	ref := "docs/platforms/aliyun.md"
	if section != "" {
		ref += "#" + section
	}
	return app.HelpText(ref, paragraphs...)
}

// inventoryHelp is the paragraph of a list that shows what the local
// inventory holds: what are the things it lists.
func inventoryHelp(what string) string { return app.InventoryHelp(what, "Alibaba Cloud") }

// confirmHelp is the two sections of a command that asks before it acts:
// shown is what a terminal shows and asks, in lines indented two spaces.
func confirmHelp(shown string) string {
	return "On a terminal:\n" + shown + "\n\nIn scripts:\n  --yes is required (exit code 2 without it)."
}

// sameNameHelp is the sentence of a group whose resources are found by
// name: what happens to a name that several of them have. pass is what
// tells them apart ("the id", "--vpc or the id").
func sameNameHelp(things, pass string) string {
	return app.HelpFill("A name that several " + things + " have is asked about on a terminal. In scripts it is exit code 5: pass " + pass + ".")
}

// The descriptions of the --region flags.
const (
	regionFlag         = "region id, such as cn-hongkong (default: the region of your login)"
	listRegionsFlag    = "region id such as cn-hongkong, or all for every region (default: the region of your login)"
	instanceRegionFlag = "look for the instance in this region only, in every enabled account of every profile"
	lbRegionFlag       = "look for the load balancer in this region only, in every enabled account of every profile"
)

// resourceGroupFlag is the description of the --resource-group of the
// commands that create something.
const resourceGroupFlag = "resource group, name or rg-... id (default: defaults.aliyun.resource_group, else default)"

// instanceArgHelp says what the <name|id> of an instance command takes.
const instanceArgHelp = `<name|id> is the name or the id (i-...) of the instance; polyctl finds
its account and region itself. On a terminal, leave it out to choose the
instance from a list.`

// instanceSizeHelp says what --type of instance resize takes.
const instanceSizeHelp = `--type is an instance type (ecs.u1-c1m2.large) or a size such as 4H8G:
4 vCPUs and 8 GiB of memory, which polyctl resolves to the cheapest x86
type in stock that the instance can change to.`

// listedOSes are the values of --os as a flag description lists them.
const listedOSes = osAlibabaCloudLinux + "|" + osWindows

// instanceTypeFlag is the description of the --type of instance create
// and ensure.
const instanceTypeFlag = "instance type id, or a size such as 2H4G (default: defaults.aliyun.ecs_instance_type)"

// sgArgHelp says what the security group argument of a command takes: arg
// is how the usage line writes it.
func sgArgHelp(arg string) string {
	return arg + ` is the id (sg-...) or the name of the group. A name is looked
for in --vpc, else in every VPC of the region. On a terminal, leave it
out to choose the group from a list.`
}

// sgRuleHelp is the form of a --rule of the security group commands.
const sgRuleHelp = `Rules:
  A rule is <protocol>:<port>:<source>, such as tcp:443:0.0.0.0/0.
    protocol  tcp, udp, icmp or all
    port      a port (443), a range (8000-8999), a name (ssh, http,
              https, mysql, postgres, rdp, ...) or all
    source    a CIDR (10.0.0.0/8, ::/0), a single address, or the id
              of a security group of the account`

// The descriptions of the flags the security group commands share.
const (
	sgRuleFlag     = "ingress rule <protocol>:<port>:<source>, such as tcp:443:0.0.0.0/0 (repeatable)"
	sgPriorityFlag = "priority of the rules added, 1-100; 1 is the highest"
	sgVPCFlag      = "look for the name in this VPC only, <name|id>"
)

// newEIPHelp is the section of the EIP commands about the flags that
// make a new EIP.
const newEIPHelp = `A new EIP:
  --bandwidth       peak bandwidth in Mbps (default 200)
  --isp             line type, such as BGP_PRO or BGP (default BGP_PRO)
  --resource-group  a name or an rg-... id (default: the group "default")
  It is pay as you go and billed by traffic. defaults.aliyun in
  config.yaml sets other defaults: eip.bandwidth, eip.isp and
  resource_group.`

// eipCostHelp is the warning of the EIP commands about what an EIP costs.
const eipCostHelp = `An EIP costs money as long as it exists, bound or not, and polyctl has
no command that releases one.`

// lbArgHelp says what the <name|id> of a load balancer command takes.
const lbArgHelp = `<name|id> is the name or the id (alb-...) of the load balancer; polyctl
finds its account and region itself. On a terminal, leave it out to
choose the load balancer from a list.`

// listenerArgHelp says what the <listener-id> of a listener command
// takes.
const listenerArgHelp = `<listener-id> is the id of the listener (lsn-...), which "listener list"
shows. On a terminal, leave it out to choose the load balancer, then the
listener, from lists.`

// certIDHelp says what the --cert of a listener command takes.
const certIDHelp = `--cert is the id of a certificate uploaded to CAS, which
"aliyun cas certificate list" shows.`

// serverGroupArgHelp says what the server group argument of a command
// takes: arg is how the usage line writes it.
func serverGroupArgHelp(arg string) string {
	return app.HelpFill(arg + " is the id (sgp-...) or the name of the server group. On a terminal, leave it out to choose the group from a list.")
}

// aclArgHelp says what the ACL argument of a command takes: arg is how
// the usage line writes it.
func aclArgHelp(arg string) string {
	return app.HelpFill(arg + " is the id (acl-...) or the name of the ACL. On a terminal, leave it out to choose the ACL from a list.")
}

// changeFlagHelp is the two sentences of an update command about the
// flags that say what to change.
const changeFlagHelp = `On a terminal, without one of these flags you are asked what to change.
In scripts, one of them is required (exit code 2 without).`

// aclEntryArgsHelp is the "Arguments:" section of the ACL entry commands.
const aclEntryArgsHelp = `Arguments:
  <acl>   the id (acl-...) or the name of the ACL
  <cidr>  an IPv4 CIDR block (203.0.113.0/24) or a single address
          (198.51.100.7, written as /32); IPv6 is not supported`
