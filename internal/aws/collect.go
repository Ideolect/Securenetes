package aws

import (
	"context"
	"errors"
	"net/url"
	"sort"
	"strings"
	"time"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3control"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"
)

// Refusal is a collect error with its way out: the CLI shows Solution first, then Problem.
type Refusal struct{ Solution, Problem string }

func (r Refusal) Error() string { return "SOLUTION: " + r.Solution + " (" + r.Problem + ")" }

// Options for Collect.
type Options struct {
	Regions   []string // empty: the configured region; "all": every region enabled for the account
	PathStyle bool     // S3 path-style addressing (the twin)
}

func code(err error) string {
	var ae smithy.APIError
	if errors.As(err, &ae) {
		return ae.ErrorCode()
	}
	return ""
}

func stamp(t *time.Time) string {
	if t == nil || t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func decode(doc *string) string {
	d := sdk.ToString(doc)
	if u, err := url.QueryUnescape(d); err == nil {
		return u
	}
	return d
}

type collector struct {
	ctx context.Context
	cfg sdk.Config
	o   Options
	s   *Snapshot
}

func (c *collector) unread(what string, err error) {
	reason := code(err)
	if reason == "" && err != nil {
		reason = err.Error()
		if len(reason) > 160 {
			reason = reason[:160]
		}
	}
	c.s.Unread = append(c.s.Unread, what+": "+reason)
}

// Collect reads one account without changing it. It needs read-only rights (the AWS managed SecurityAudit
// policy covers every call); anything it cannot read is listed in Unread, never reported as safe.
func Collect(ctx context.Context, cfg sdk.Config, o Options) (*Snapshot, error) {
	id, err := sts.NewFromConfig(cfg).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return nil, Refusal{"give the AWS CLI credentials for the account (aws configure, aws sso login or AWS_PROFILE), " +
			"then run again.", err.Error()}
	}
	part := "aws"
	if arn := strings.Split(sdk.ToString(id.Arn), ":"); len(arn) > 2 {
		part = arn[1]
	}
	s := &Snapshot{Kind: Kind, Taken: time.Now().UTC().Format(time.RFC3339), Account: sdk.ToString(id.Account), Partition: part,
		Users: []User{}, Groups: []Group{}, Roles: []Role{}, Policies: []Managed{}, Buckets: []Bucket{}, Regional: []Region{},
		Unread: []string{}}
	c := &collector{ctx, cfg, o, s}
	regions, err := c.regions()
	if err != nil {
		return nil, err
	}
	s.Regions = regions
	c.iamAccount()
	c.iamPrincipals()
	c.s3()
	for _, r := range regions {
		c.region(r)
	}
	sort.Strings(s.Unread)
	return s, nil
}

func (c *collector) regions() ([]string, error) {
	if len(c.o.Regions) == 1 && c.o.Regions[0] == "all" {
		out, err := ec2.NewFromConfig(c.cfg).DescribeRegions(c.ctx, &ec2.DescribeRegionsInput{})
		if err != nil {
			return nil, Refusal{"allow ec2:DescribeRegions, or name the regions with --region.", err.Error()}
		}
		var rs []string
		for _, r := range out.Regions {
			rs = append(rs, sdk.ToString(r.RegionName))
		}
		sort.Strings(rs)
		return rs, nil
	}
	if len(c.o.Regions) > 0 {
		return c.o.Regions, nil
	}
	if c.cfg.Region == "" {
		return nil, Refusal{"name the regions to read with --region (e.g. --region ap-south-1 or --region all).",
			"no region is set in the AWS configuration"}
	}
	return []string{c.cfg.Region}, nil
}

func (c *collector) iamAccount() {
	cl := iam.NewFromConfig(c.cfg)
	if sum, err := cl.GetAccountSummary(c.ctx, &iam.GetAccountSummaryInput{}); err != nil {
		c.unread("iam account summary (root MFA and keys)", err)
		c.s.Root = Root{MFA: true} // unknown: never report a root hole that was not read
	} else {
		c.s.Root = Root{MFA: sum.SummaryMap["AccountMFAEnabled"] == 1, AccessKeys: sum.SummaryMap["AccountAccessKeysPresent"] == 1}
	}
	pp, err := cl.GetAccountPasswordPolicy(c.ctx, &iam.GetAccountPasswordPolicyInput{})
	switch {
	case err == nil && pp.PasswordPolicy != nil:
		p := pp.PasswordPolicy
		c.s.PasswordPolicy = &PasswordPolicy{MinLength: int(sdk.ToInt32(p.MinimumPasswordLength)), Symbols: p.RequireSymbols,
			Numbers: p.RequireNumbers, Uppercase: p.RequireUppercaseCharacters, Lowercase: p.RequireLowercaseCharacters,
			MaxAge: int(sdk.ToInt32(p.MaxPasswordAge)), ReusePrevention: int(sdk.ToInt32(p.PasswordReusePrevention)),
			AllowChange: p.AllowUsersToChangePassword, HardExpiry: sdk.ToBool(p.HardExpiry)}
	case code(err) == "NoSuchEntity":
	default:
		c.unread("iam password policy", err)
		c.s.PasswordPolicy = &PasswordPolicy{MinLength: 14, Symbols: true, Numbers: true, Uppercase: true, Lowercase: true,
			ReusePrevention: 24} // unknown: treated as strong so nothing is changed on a guess
	}
}

func (c *collector) policies(attached func() ([]string, error), names func() ([]string, error),
	get func(string) (*string, error), what string) ([]string, []Policy) {
	arns, err := attached()
	if err != nil {
		c.unread(what+" attached policies", err)
	}
	var inline []Policy
	ns, err := names()
	if err != nil {
		c.unread(what+" inline policies", err)
	}
	for _, n := range ns {
		doc, err := get(n)
		if err != nil {
			c.unread(what+" inline policy "+n, err)
			continue
		}
		inline = append(inline, Policy{n, decode(doc)})
	}
	if arns == nil {
		arns = []string{}
	}
	if inline == nil {
		inline = []Policy{}
	}
	return arns, inline
}

func (c *collector) iamPrincipals() {
	cl := iam.NewFromConfig(c.cfg)
	ctx := c.ctx
	used := map[string]bool{}
	users := iam.NewListUsersPaginator(cl, &iam.ListUsersInput{})
	for users.HasMorePages() {
		page, err := users.NextPage(ctx)
		if err != nil {
			c.unread("iam users", err)
			break
		}
		for _, x := range page.Users {
			name := sdk.ToString(x.UserName)
			u := User{Name: name, Created: stamp(x.CreateDate), LastSeen: stamp(x.PasswordLastUsed), Keys: []Key{}, Groups: []string{}}
			if _, err := cl.GetLoginProfile(ctx, &iam.GetLoginProfileInput{UserName: x.UserName}); err == nil {
				u.Console = true
			} else if code(err) != "NoSuchEntity" {
				c.unread("iam login profile of "+name, err)
			}
			if m, err := cl.ListMFADevices(ctx, &iam.ListMFADevicesInput{UserName: x.UserName}); err == nil {
				u.MFA = len(m.MFADevices) > 0
			} else {
				c.unread("iam MFA of "+name, err)
				u.MFA = true // unknown: never report a hole that was not read
			}
			if ks, err := cl.ListAccessKeys(ctx, &iam.ListAccessKeysInput{UserName: x.UserName}); err == nil {
				for _, k := range ks.AccessKeyMetadata {
					key := Key{ID: sdk.ToString(k.AccessKeyId), Status: string(k.Status), Created: stamp(k.CreateDate)}
					if lu, err := cl.GetAccessKeyLastUsed(ctx, &iam.GetAccessKeyLastUsedInput{AccessKeyId: k.AccessKeyId}); err == nil {
						if lu.AccessKeyLastUsed != nil {
							key.LastUsed = stamp(lu.AccessKeyLastUsed.LastUsedDate)
						}
					} else {
						c.unread("iam last use of key "+key.ID, err)
						key.LastUsed = c.s.Taken // unknown: never deactivate a key that may be in use
					}
					u.Keys = append(u.Keys, key)
				}
			} else {
				c.unread("iam access keys of "+name, err)
			}
			if gs, err := cl.ListGroupsForUser(ctx, &iam.ListGroupsForUserInput{UserName: x.UserName}); err == nil {
				for _, g := range gs.Groups {
					u.Groups = append(u.Groups, sdk.ToString(g.GroupName))
				}
			} else {
				c.unread("iam groups of "+name, err)
			}
			u.Attached, u.Inline = c.policies(func() ([]string, error) {
				out, err := cl.ListAttachedUserPolicies(ctx, &iam.ListAttachedUserPoliciesInput{UserName: x.UserName})
				if err != nil {
					return nil, err
				}
				return arnsOf(out.AttachedPolicies), nil
			}, func() ([]string, error) {
				out, err := cl.ListUserPolicies(ctx, &iam.ListUserPoliciesInput{UserName: x.UserName})
				if err != nil {
					return nil, err
				}
				return out.PolicyNames, nil
			}, func(n string) (*string, error) {
				out, err := cl.GetUserPolicy(ctx, &iam.GetUserPolicyInput{UserName: x.UserName, PolicyName: sdk.String(n)})
				if err != nil {
					return nil, err
				}
				return out.PolicyDocument, nil
			}, "user "+name)
			for _, a := range u.Attached {
				used[a] = true
			}
			c.s.Users = append(c.s.Users, u)
		}
	}
	groups := iam.NewListGroupsPaginator(cl, &iam.ListGroupsInput{})
	for groups.HasMorePages() {
		page, err := groups.NextPage(ctx)
		if err != nil {
			c.unread("iam groups", err)
			break
		}
		for _, x := range page.Groups {
			g := Group{Name: sdk.ToString(x.GroupName)}
			g.Attached, g.Inline = c.policies(func() ([]string, error) {
				out, err := cl.ListAttachedGroupPolicies(ctx, &iam.ListAttachedGroupPoliciesInput{GroupName: x.GroupName})
				if err != nil {
					return nil, err
				}
				return arnsOf(out.AttachedPolicies), nil
			}, func() ([]string, error) {
				out, err := cl.ListGroupPolicies(ctx, &iam.ListGroupPoliciesInput{GroupName: x.GroupName})
				if err != nil {
					return nil, err
				}
				return out.PolicyNames, nil
			}, func(n string) (*string, error) {
				out, err := cl.GetGroupPolicy(ctx, &iam.GetGroupPolicyInput{GroupName: x.GroupName, PolicyName: sdk.String(n)})
				if err != nil {
					return nil, err
				}
				return out.PolicyDocument, nil
			}, "group "+g.Name)
			for _, a := range g.Attached {
				used[a] = true
			}
			c.s.Groups = append(c.s.Groups, g)
		}
	}
	roles := iam.NewListRolesPaginator(cl, &iam.ListRolesInput{})
	for roles.HasMorePages() {
		page, err := roles.NextPage(ctx)
		if err != nil {
			c.unread("iam roles", err)
			break
		}
		for _, x := range page.Roles {
			r := Role{Name: sdk.ToString(x.RoleName), Path: sdk.ToString(x.Path), Trust: decode(x.AssumeRolePolicyDocument)}
			if r.Path == "" {
				r.Path = "/"
			}
			r.Attached, r.Inline = c.policies(func() ([]string, error) {
				out, err := cl.ListAttachedRolePolicies(ctx, &iam.ListAttachedRolePoliciesInput{RoleName: x.RoleName})
				if err != nil {
					return nil, err
				}
				return arnsOf(out.AttachedPolicies), nil
			}, func() ([]string, error) {
				out, err := cl.ListRolePolicies(ctx, &iam.ListRolePoliciesInput{RoleName: x.RoleName})
				if err != nil {
					return nil, err
				}
				return out.PolicyNames, nil
			}, func(n string) (*string, error) {
				out, err := cl.GetRolePolicy(ctx, &iam.GetRolePolicyInput{RoleName: x.RoleName, PolicyName: sdk.String(n)})
				if err != nil {
					return nil, err
				}
				return out.PolicyDocument, nil
			}, "role "+r.Name)
			for _, a := range r.Attached {
				used[a] = true
			}
			c.s.Roles = append(c.s.Roles, r)
		}
	}
	var arns []string
	for a := range used {
		if !strings.Contains(a, ":iam::aws:policy/") {
			arns = append(arns, a)
		}
	}
	sort.Strings(arns)
	for _, a := range arns {
		p, err := cl.GetPolicy(ctx, &iam.GetPolicyInput{PolicyArn: sdk.String(a)})
		if err != nil || p.Policy == nil {
			c.unread("iam policy "+a, err)
			continue
		}
		v, err := cl.GetPolicyVersion(ctx, &iam.GetPolicyVersionInput{PolicyArn: sdk.String(a), VersionId: p.Policy.DefaultVersionId})
		if err != nil || v.PolicyVersion == nil {
			c.unread("iam policy version "+a, err)
			continue
		}
		c.s.Policies = append(c.s.Policies, Managed{ARN: a, Name: sdk.ToString(p.Policy.PolicyName), Document: decode(v.PolicyVersion.Document)})
	}
}

func arnsOf(ps []iamtypes.AttachedPolicy) []string {
	out := []string{}
	for _, p := range ps {
		out = append(out, sdk.ToString(p.PolicyArn))
	}
	sort.Strings(out)
	return out
}

func (c *collector) s3client(region string) *s3.Client {
	return s3.NewFromConfig(c.cfg, func(o *s3.Options) {
		if region != "" {
			o.Region = region
		}
		o.UsePathStyle = c.o.PathStyle
	})
}

func (c *collector) s3() {
	ctx := c.ctx
	ctrl := s3control.NewFromConfig(c.cfg)
	if pab, err := ctrl.GetPublicAccessBlock(ctx, &s3control.GetPublicAccessBlockInput{AccountId: sdk.String(c.s.Account)}); err == nil {
		b := pab.PublicAccessBlockConfiguration
		c.s.AccountBlock = &Block{sdk.ToBool(b.BlockPublicAcls), sdk.ToBool(b.IgnorePublicAcls), sdk.ToBool(b.BlockPublicPolicy),
			sdk.ToBool(b.RestrictPublicBuckets)}
	} else if code(err) != "NoSuchPublicAccessBlockConfiguration" {
		c.unread("s3 account Block Public Access", err)
		c.s.AccountBlock = &Block{true, true, true, true} // unknown: never change on a guess
	}
	list, err := c.s3client("").ListBuckets(ctx, &s3.ListBucketsInput{})
	if err != nil {
		c.unread("s3 buckets", err)
		return
	}
	for _, x := range list.Buckets {
		b := Bucket{Name: sdk.ToString(x.Name), ACLPublic: []string{}}
		if loc, err := c.s3client("").GetBucketLocation(ctx, &s3.GetBucketLocationInput{Bucket: x.Name}); err == nil {
			b.Region = string(loc.LocationConstraint)
			switch b.Region {
			case "":
				b.Region = "us-east-1"
			case "EU":
				b.Region = "eu-west-1"
			}
		} else {
			c.unread("s3 location of "+b.Name, err)
		}
		cl := c.s3client(b.Region)
		if pab, err := cl.GetPublicAccessBlock(ctx, &s3.GetPublicAccessBlockInput{Bucket: x.Name}); err == nil {
			p := pab.PublicAccessBlockConfiguration
			b.Block = &Block{sdk.ToBool(p.BlockPublicAcls), sdk.ToBool(p.IgnorePublicAcls), sdk.ToBool(p.BlockPublicPolicy),
				sdk.ToBool(p.RestrictPublicBuckets)}
		} else if code(err) != "NoSuchPublicAccessBlockConfiguration" {
			c.unread("s3 Block Public Access of "+b.Name, err)
			b.Block = &Block{true, true, true, true}
		}
		if pol, err := cl.GetBucketPolicy(ctx, &s3.GetBucketPolicyInput{Bucket: x.Name}); err == nil {
			b.Policy = sdk.ToString(pol.Policy)
		} else if code(err) != "NoSuchBucketPolicy" {
			c.unread("s3 policy of "+b.Name, err)
		}
		if acl, err := cl.GetBucketAcl(ctx, &s3.GetBucketAclInput{Bucket: x.Name}); err == nil {
			for _, g := range acl.Grants {
				if g.Grantee == nil {
					continue
				}
				uri := sdk.ToString(g.Grantee.URI)
				if strings.HasSuffix(uri, "/global/AllUsers") || strings.HasSuffix(uri, "/global/AuthenticatedUsers") {
					b.ACLPublic = append(b.ACLPublic, uri[strings.LastIndex(uri, "/")+1:]+":"+string(g.Permission))
				}
			}
			sort.Strings(b.ACLPublic)
		} else {
			c.unread("s3 ACL of "+b.Name, err)
		}
		if st, err := cl.GetBucketPolicyStatus(ctx, &s3.GetBucketPolicyStatusInput{Bucket: x.Name}); err == nil && st.PolicyStatus != nil {
			pub := sdk.ToBool(st.PolicyStatus.IsPublic)
			b.AWSPublic = &pub
		}
		c.s.Buckets = append(c.s.Buckets, b)
	}
}

func (c *collector) region(name string) {
	ctx := c.ctx
	r := Region{Name: name, SecurityGroups: []SG{}, Instances: []Instance{}, Trails: []Trail{}}
	cl := ec2.NewFromConfig(c.cfg, func(o *ec2.Options) { o.Region = name })
	if e, err := cl.GetEbsEncryptionByDefault(ctx, &ec2.GetEbsEncryptionByDefaultInput{}); err == nil {
		r.EBSEncryption = e.EbsEncryptionByDefault
	} else {
		c.unread("ec2 EBS default encryption in "+name, err)
	}
	sgs := ec2.NewDescribeSecurityGroupsPaginator(cl, &ec2.DescribeSecurityGroupsInput{})
	for sgs.HasMorePages() {
		page, err := sgs.NextPage(ctx)
		if err != nil {
			c.unread("ec2 security groups in "+name, err)
			break
		}
		for _, g := range page.SecurityGroups {
			sg := SG{ID: sdk.ToString(g.GroupId), Name: sdk.ToString(g.GroupName), VPC: sdk.ToString(g.VpcId), Ingress: []Perm{}}
			for _, p := range g.IpPermissions {
				sg.Ingress = append(sg.Ingress, perms(p)...)
				sg.GroupRefs += len(p.UserIdGroupPairs)
			}
			r.SecurityGroups = append(r.SecurityGroups, sg)
		}
	}
	inst := ec2.NewDescribeInstancesPaginator(cl, &ec2.DescribeInstancesInput{})
	for inst.HasMorePages() {
		page, err := inst.NextPage(ctx)
		if err != nil {
			c.unread("ec2 instances in "+name, err)
			break
		}
		for _, res := range page.Reservations {
			for _, i := range res.Instances {
				x := Instance{ID: sdk.ToString(i.InstanceId), Tokens: "optional", Endpoint: "enabled", SGs: []string{},
					PublicIP: i.PublicIpAddress != nil}
				if i.State != nil {
					x.State = string(i.State.Name)
				}
				if m := i.MetadataOptions; m != nil {
					x.Tokens, x.Endpoint, x.HopLimit = string(m.HttpTokens), string(m.HttpEndpoint), int(sdk.ToInt32(m.HttpPutResponseHopLimit))
				}
				for _, g := range i.SecurityGroups {
					x.SGs = append(x.SGs, sdk.ToString(g.GroupId))
				}
				r.Instances = append(r.Instances, x)
			}
		}
	}
	ct := cloudtrail.NewFromConfig(c.cfg, func(o *cloudtrail.Options) { o.Region = name })
	if trails, err := ct.DescribeTrails(ctx, &cloudtrail.DescribeTrailsInput{IncludeShadowTrails: sdk.Bool(true)}); err == nil {
		r.TrailsRead = true
		for _, t := range trails.TrailList {
			tr := Trail{Name: sdk.ToString(t.Name), HomeRegion: sdk.ToString(t.HomeRegion), MultiRegion: sdk.ToBool(t.IsMultiRegionTrail)}
			if st, err := ct.GetTrailStatus(ctx, &cloudtrail.GetTrailStatusInput{Name: t.TrailARN}); err == nil {
				tr.Logging = sdk.ToBool(st.IsLogging)
			} else {
				c.unread("cloudtrail status of "+tr.Name, err)
				tr.Logging = true // unknown: never report a hole that was not read
			}
			r.Trails = append(r.Trails, tr)
		}
	} else {
		c.unread("cloudtrail trails in "+name, err)
	}
	c.s.Regional = append(c.s.Regional, r)
}

func perms(p ec2types.IpPermission) []Perm {
	proto := sdk.ToString(p.IpProtocol)
	switch proto {
	case "6":
		proto = "tcp"
	case "17":
		proto = "udp"
	case "1":
		proto = "icmp"
	case "58":
		proto = "icmpv6"
	}
	from, to := int(sdk.ToInt32(p.FromPort)), int(sdk.ToInt32(p.ToPort))
	if proto == "-1" {
		from, to = -1, -1
	}
	var out []Perm
	for _, r := range p.IpRanges {
		out = append(out, Perm{proto, from, to, sdk.ToString(r.CidrIp)})
	}
	for _, r := range p.Ipv6Ranges {
		out = append(out, Perm{proto, from, to, sdk.ToString(r.CidrIpv6)})
	}
	return out
}
