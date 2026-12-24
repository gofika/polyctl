package aws

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/spf13/cobra"

	"github.com/gofika/polyctl/internal/app"
	"github.com/gofika/polyctl/internal/platform"
)

// managedTag marks the security groups polyctl created; the bastion
// groups are found by name and this tag.
const managedTag = "polyctl:managed"

// ec2Access is the app.AccessBackend of one EC2 instance: the bastion
// security group of its VPC (polyctl-bastion-ssh / -rdp), one ingress rule
// per machine, the machine named in the rule's description.
type ec2Access struct {
	rt              *app.Runtime
	c               *client
	profile, region string
	vpc             string
	// groups are the ids of the instance's groups (at create: the groups
	// it will be launched with).
	groups []string
	// instanceID is "" at create; label and nics describe an existing one.
	instanceID string
	label      string
	nics       int
	// ipv6 says the instance has (at create: gets) an IPv6 address.
	ipv6 bool
}

var (
	_ app.AccessBackend      = (*ec2Access)(nil)
	_ app.AccessSourceFilter = (*ec2Access)(nil)
)

func (a *ec2Access) AccessSource(src platform.AccessSource) (platform.AccessSource, error) {
	label := "the new instance"
	if a.instanceID != "" {
		label = "instance " + a.label
	}
	return app.InstanceAccessSource(src, a.ipv6, label)
}

func (a *ec2Access) Kind() string { return "security-group" }

func (a *ec2Access) InstanceGroups(ctx context.Context) ([]platform.SecurityGroup, error) {
	if len(a.groups) == 0 {
		return nil, nil
	}
	return a.c.ListSecurityGroups(ctx, a.region, platform.SecurityGroupFilter{IDs: a.groups})
}

func (a *ec2Access) FindGroup(ctx context.Context, name string, port int) (*app.AccessGroup, error) {
	sgs, err := a.c.FindSecurityGroups(ctx, a.region, name, a.vpc)
	if err != nil || len(sgs) == 0 {
		return nil, err
	}
	sg := sgs[0]
	if sg.Tags[managedTag] != "true" {
		return nil, fmt.Errorf("security group %s (%s) of %s is not polyctl's (no tag %s=true), so polyctl leaves it alone: rename it, or pass --access=false",
			name, sg.ID, a.vpc, managedTag)
	}
	g := &app.AccessGroup{ID: sg.ID, Name: sg.Name}
	for _, r := range sg.Ingress {
		if r.Protocol == "tcp" && r.FromPort == port && r.ToPort == port && (r.SourceType == platform.SourceIPv4 || r.SourceType == platform.SourceIPv6) {
			g.Entries = append(g.Entries, platform.AccessEntry{Source: r.Source, Owner: platform.AccessOwner(r.Description)})
		}
	}
	return g, nil
}

func (a *ec2Access) CreateGroup(ctx context.Context, name string, port int, entries []platform.AccessEntry) (string, error) {
	tags, err := sgTags(a.rt, a.profile, name)
	if err != nil {
		return "", err
	}
	id, err := a.c.CreateSecurityGroup(ctx, platform.SecurityGroupSpec{Region: a.region, Name: name, VPC: a.vpc, Tags: tags,
		Description: "polyctl: tcp " + strconv.Itoa(port) + " from the machines the rule descriptions name"})
	if err != nil {
		return "", err
	}
	err = a.add(ctx, id, port, entries)
	a.refresh(ctx, id)
	return id, err
}

// refresh brings the inventory in line with a group this run changed, so
// that `security-group list` and `find` know it without a sync.
func (a *ec2Access) refresh(ctx context.Context, id string) {
	refreshSG(ctx, a.rt, &sgScope{c: a.c, profile: a.profile, region: a.region}, id)
}

func (a *ec2Access) UpdateGroup(ctx context.Context, g app.AccessGroup, port int, add, remove []platform.AccessEntry) error {
	defer a.refresh(ctx, g.ID)
	if err := a.add(ctx, g.ID, port, add); err != nil {
		return err
	}
	rules, err := accessRules(port, remove)
	if err != nil || len(rules) == 0 {
		return err
	}
	_, err = a.c.RemoveIngressRules(ctx, a.region, g.ID, rules)
	return err
}

// add authorizes entries, each with its owner as the description.
func (a *ec2Access) add(ctx context.Context, id string, port int, entries []platform.AccessEntry) error {
	for _, e := range entries {
		rules, err := accessRules(port, []platform.AccessEntry{e})
		if err != nil {
			return err
		}
		if _, err := a.c.AddIngressRules(ctx, a.region, id, rules, e.Owner); err != nil {
			return err
		}
	}
	return nil
}

func accessRules(port int, entries []platform.AccessEntry) ([]platform.IngressRule, error) {
	role := platform.BastionRole{Port: port}
	out := make([]platform.IngressRule, 0, len(entries))
	for _, e := range entries {
		r, err := role.Rule(e.Source)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

func (a *ec2Access) Attachment(g app.AccessGroup) (bool, error) {
	if g.ID != "" && slices.Contains(a.groups, g.ID) {
		return true, nil
	}
	// The quota of security groups per network interface is adjustable
	// (5 by default, up to 16), so AWS enforces it: RunInstances and
	// ModifyInstanceAttribute answer SecurityGroupsPerInstanceLimitExceeded.
	if a.instanceID != "" && a.nics > 1 {
		return false, fmt.Errorf("%w: instance %s has %d network interfaces; polyctl does not attach %s to an instance with several (attach it to the network interface in AWS)",
			platform.ErrNotSupported, a.label, a.nics, g.Name)
	}
	return false, nil
}

func (a *ec2Access) Attach(ctx context.Context, g app.AccessGroup) error {
	groups := append(slices.Clone(a.groups), g.ID)
	if err := a.c.SetInstanceSecurityGroups(ctx, a.region, a.instanceID, groups); err != nil {
		return err
	}
	a.groups = groups
	return nil
}

// loginInterfaceGroupIDs are the groups of the network interface a login
// reaches: the one holding the instance's public IPv4 address, else the
// primary one. AWS evaluates groups per interface, and Instance.SecurityGroups
// is the union over all of them, so on an instance with several a group of
// another interface would count as letting the address in.
func loginInterfaceGroupIDs(in ec2types.Instance) []string {
	if len(in.NetworkInterfaces) <= 1 {
		return instanceGroupIDs(in)
	}
	pub := awssdk.ToString(in.PublicIpAddress)
	var login *ec2types.InstanceNetworkInterface
	for i := range in.NetworkInterfaces {
		n := &in.NetworkInterfaces[i]
		if pub != "" && n.Association != nil && awssdk.ToString(n.Association.PublicIp) == pub {
			login = n
			break
		}
		if login == nil && n.Attachment != nil && awssdk.ToInt32(n.Attachment.DeviceIndex) == 0 {
			login = n
		}
	}
	if login == nil {
		return nil
	}
	var out []string
	for _, g := range login.Groups {
		if id := awssdk.ToString(g.GroupId); id != "" {
			out = append(out, id)
		}
	}
	return out
}

// describeSubnet returns a subnet.
func (c *client) describeSubnet(ctx context.Context, region, subnet string) (ec2types.Subnet, error) {
	region = c.regionOr(region)
	out, err := c.ec2For(region).DescribeSubnets(ctx, &ec2.DescribeSubnetsInput{SubnetIds: []string{subnet}})
	if err != nil {
		return ec2types.Subnet{}, ec2Err("DescribeSubnets", region, err)
	}
	for _, sn := range out.Subnets {
		if awssdk.ToString(sn.SubnetId) == subnet {
			return sn, nil
		}
	}
	return ec2types.Subnet{}, fmt.Errorf("%w: subnet %s in %s", platform.ErrNotFound, subnet, region)
}

// instanceHasIPv6 reports whether an instance has an IPv6 address.
func instanceHasIPv6(in ec2types.Instance) bool {
	if awssdk.ToString(in.Ipv6Address) != "" {
		return true
	}
	for _, n := range in.NetworkInterfaces {
		if len(n.Ipv6Addresses) > 0 {
			return true
		}
	}
	return false
}

// createAccess adds to plan the steps that open the login port of a new
// instance in subnet with the groups sgs (none: the VPC's default group).
// It returns the groups to launch the instance with, given the id of the
// bastion group once its step ran; nil when the instance needs none (the
// port is open to this machine already, sgs hold the bastion group, or
// the address is not known).
func createAccess(ctx context.Context, rt *app.Runtime, plan *platform.Plan, c *client, profile, region, subnet string, sgs []string, windows bool) (func() []string, string, error) {
	src, ok := rt.CreateAccessSource(ctx, ec2InstanceTree)
	if !ok {
		return nil, "", nil
	}
	sn, err := c.describeSubnet(ctx, region, subnet)
	if err != nil {
		return nil, "", err
	}
	// polyctl asks for no IPv6 address; a subnet may give one by itself.
	vpc, ipv6 := awssdk.ToString(sn.VpcId), awssdk.ToBool(sn.AssignIpv6AddressOnCreation)
	groups := slices.Clone(sgs)
	if len(groups) == 0 {
		// The default group is what AWS gives an instance launched with
		// no group; launched with the bastion group, it must be named.
		def, err := c.FindSecurityGroups(ctx, region, "default", vpc)
		if err != nil {
			return nil, "", err
		}
		if len(def) == 0 {
			return nil, "", fmt.Errorf("%w: the default security group of %s", platform.ErrNotFound, vpc)
		}
		groups = []string{def[0].ID}
	}
	ap, err := app.AddAccessSteps(ctx, plan, app.AccessRequest{Backend: &ec2Access{rt: rt, c: c, profile: profile, region: region, vpc: vpc, groups: groups, ipv6: ipv6},
		Windows: windows, Source: src})
	if err != nil || !ap.Needed || ap.Attached {
		return nil, "", err
	}
	return func() []string { return append(slices.Clone(groups), plan.ID(ap.Resource)) }, strings.Join(groups, ",") + "," + ap.Name, nil
}

// `aws ec2 instance access` opens the login port of an existing instance.
func ec2AccessCmd(rt *app.Runtime) *cobra.Command {
	var region string
	return app.AccessCommand(rt, app.InstanceAccessCommand{
		Platform: platform.AWS,
		Tree:     ec2InstanceTree,
		Detail: `The group is a security group of the instance's VPC, tagged
polyctl:managed=true, added to the instance's other groups.`,
		Flags: func(cmd *cobra.Command) {
			cmd.Flags().StringVar(&region, "region", "", instanceRegionFlag)
		},
		Resolve: func(ctx context.Context, arg string) (*app.AccessInstance, error) {
			if arg == "" {
				ref, err := pickInstanceRef(ctx, rt, "<name|id>", "", region, "instance", false, func(in instanceInfo) bool {
					return in.State != stateTerminated && in.State != stateShuttingDown
				})
				if err != nil {
					return nil, err
				}
				arg = ref
			}
			l, err := resolveInstance(ctx, rt, arg, region, false)
			if err != nil {
				return nil, err
			}
			vpc := awssdk.ToString(l.inst.VpcId)
			if vpc == "" {
				// Without it the bastion group of any VPC of the region
				// could match by name.
				return nil, fmt.Errorf("%w: instance %s (%s) reports no VPC, and polyctl opens the login port through a security group of the VPC",
					platform.ErrNotSupported, instanceLabel(l.inst), instanceState(l.inst))
			}
			be := &ec2Access{rt: rt, c: l.c, profile: l.profile, region: l.region, vpc: vpc,
				groups: loginInterfaceGroupIDs(l.inst), instanceID: l.id(), label: instanceLabel(l.inst), nics: len(l.inst.NetworkInterfaces),
				ipv6: instanceHasIPv6(l.inst)}
			return &app.AccessInstance{Name: l.name(), ID: l.id(), Target: l.target(),
				Windows: l.inst.Platform == ec2types.PlatformValuesWindows, Backend: be}, nil
		},
	})
}
