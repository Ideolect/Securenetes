package prove

// The AWS API twin: one account rebuilt from its snapshot in LocalStack on the isolated mirror network.
// The same collector reads the twin; the same heal script (IDs translated) runs against it with the AWS CLI.
// Proof is at the API level, like the Kubernetes API-server twin: the twin answers the AWS APIs but does not
// enforce access (an anonymous read of a public bucket works before and after), so a hole counts as closed when
// re-reading the twin no longer finds it, and health is the integrity gate: the heal changed only what it declared.

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"time"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/aws-sdk-go-v2/service/s3control"
	s3ctltypes "github.com/aws/aws-sdk-go-v2/service/s3control/types"

	"github.com/mzpworkspace/securenetes/internal/aws"
	"github.com/mzpworkspace/securenetes/internal/rules"
)

// Images of the AWS twin, pinned to exact versions: 4.14.0 is the last LocalStack community build that runs
// without a sign-in token. The twin runs with no network access.
const (
	TwinImage   = "localstack/localstack:4.14.0"
	AWSCLIImage = "amazon/aws-cli:2.43.5"
	twinAccount = "000000000000"
	twinHost    = "aws-twin"
	twinAMI     = "ami-12345678"
)

// AWSTwin is one account's twin.
type AWSTwin struct {
	name string // the twin's container
	cfg  sdk.Config
	ip   string
	real map[string]string // twin ID -> real ID (keys, security groups, instances, VPCs, policy ARNs)
	twin map[string]string // real ID -> twin ID
	// Differences: what the twin could not rebuild exactly (shown, never hidden).
	Differences []string
}

func (t *AWSTwin) pair(realID, twinID string) { t.real[twinID], t.twin[realID] = realID, twinID }

func (t *AWSTwin) differ(format string, a ...any) {
	t.Differences = append(t.Differences, fmt.Sprintf(format, a...))
}

// StartAWSTwin starts LocalStack on the mirror network and waits until it answers.
func (m *Mirror) StartAWSTwin(region string) (*AWSTwin, error) {
	for _, img := range []string{TwinImage, AWSCLIImage} {
		if !m.EnsureImage(img) {
			return nil, fmt.Errorf("SOLUTION: pull %s (docker pull %s) and run again", img, img)
		}
	}
	name, err := m.startWith(twinHost, TwinImage, []string{"--network-alias", twinAccount + "." + twinHost},
		map[string]string{"SERVICES": "iam,sts,s3,s3control,ec2", "DISABLE_EVENTS": "1", "LOCALSTACK_TELEMETRY_DISABLED": "1"})
	if err != nil {
		return nil, err
	}
	c, ip := m.run(0, "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", name)
	if c != 0 || net.ParseIP(ip) == nil {
		return nil, fmt.Errorf("the AWS twin has no address on the mirror network: %s", ip)
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	hc := &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{Proxy: nil,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, net.JoinHostPort(ip, "4566")) // every twin host name is the twin
		}}}
	deadline := time.Now().Add(3 * time.Minute)
	for {
		resp, err := hc.Get("http://" + twinHost + ":4566/_localstack/health")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				break
			}
		}
		if time.Now().After(deadline) {
			_, logs := m.run(0, "logs", "--tail", "20", name)
			return nil, fmt.Errorf("the AWS twin did not start: %v %s", err, logs)
		}
		time.Sleep(2 * time.Second)
	}
	cfg := sdk.Config{Region: region, Credentials: credentials.NewStaticCredentialsProvider("test", "test", ""),
		HTTPClient: hc, BaseEndpoint: sdk.String("http://" + twinHost + ":4566"), RetryMaxAttempts: 3}
	return &AWSTwin{name: name, cfg: cfg, ip: ip, real: map[string]string{}, twin: map[string]string{}}, nil
}

func policyARN(arn, account string) string {
	if strings.Contains(arn, ":iam::aws:policy/") {
		return arn
	}
	i := strings.Index(arn, ":iam::")
	return arn[:i] + ":iam::" + account + arn[i+len(":iam::")+12:]
}

func twinPassword() string { return "Sn-" + randHex(8) + "!aA1" }

// Rebuild makes the twin hold the account in the snapshot: same names, settings and documents.
func (t *AWSTwin) Rebuild(ctx context.Context, s *aws.Snapshot) error {
	ic := iam.NewFromConfig(t.cfg)
	if p := s.PasswordPolicy; p != nil {
		in := &iam.UpdateAccountPasswordPolicyInput{MinimumPasswordLength: sdk.Int32(int32(max(p.MinLength, 6))),
			RequireSymbols: p.Symbols, RequireNumbers: p.Numbers, RequireUppercaseCharacters: p.Uppercase,
			RequireLowercaseCharacters: p.Lowercase, AllowUsersToChangePassword: p.AllowChange, HardExpiry: sdk.Bool(p.HardExpiry)}
		if p.MaxAge > 0 {
			in.MaxPasswordAge = sdk.Int32(int32(p.MaxAge))
		}
		if p.ReusePrevention > 0 {
			in.PasswordReusePrevention = sdk.Int32(int32(p.ReusePrevention))
		}
		if _, err := ic.UpdateAccountPasswordPolicy(ctx, in); err != nil {
			return fmt.Errorf("twin password policy: %w", err)
		}
	}
	for _, m := range s.Policies {
		path := "/"
		if i, j := strings.Index(m.ARN, ":policy/"), strings.LastIndex(m.ARN, "/"); j > i+len(":policy") {
			path = m.ARN[i+len(":policy") : j+1]
		}
		out, err := ic.CreatePolicy(ctx, &iam.CreatePolicyInput{PolicyName: sdk.String(m.Name), Path: sdk.String(path),
			PolicyDocument: sdk.String(m.Document)})
		if err != nil {
			return fmt.Errorf("twin policy %s: %w", m.Name, err)
		}
		t.pair(m.ARN, sdk.ToString(out.Policy.Arn))
	}
	attach := func(arns []string, do func(string) error, who string) {
		for _, a := range arns {
			ta := t.twin[a]
			if ta == "" {
				ta = policyARN(a, twinAccount)
			}
			if err := do(ta); err != nil {
				t.differ("%s: could not attach %s in the twin (%v)", who, a, err)
			}
		}
	}
	for _, g := range s.Groups {
		if _, err := ic.CreateGroup(ctx, &iam.CreateGroupInput{GroupName: sdk.String(g.Name)}); err != nil {
			return fmt.Errorf("twin group %s: %w", g.Name, err)
		}
		attach(g.Attached, func(a string) error {
			_, err := ic.AttachGroupPolicy(ctx, &iam.AttachGroupPolicyInput{GroupName: sdk.String(g.Name), PolicyArn: sdk.String(a)})
			return err
		}, "group "+g.Name)
		for _, p := range g.Inline {
			if _, err := ic.PutGroupPolicy(ctx, &iam.PutGroupPolicyInput{GroupName: sdk.String(g.Name), PolicyName: sdk.String(p.Name),
				PolicyDocument: sdk.String(p.Document)}); err != nil {
				t.differ("group %s: inline policy %s not rebuilt (%v)", g.Name, p.Name, err)
			}
		}
	}
	for _, u := range s.Users {
		name := sdk.String(u.Name)
		if _, err := ic.CreateUser(ctx, &iam.CreateUserInput{UserName: name}); err != nil {
			return fmt.Errorf("twin user %s: %w", u.Name, err)
		}
		if u.Console {
			if _, err := ic.CreateLoginProfile(ctx, &iam.CreateLoginProfileInput{UserName: name, Password: sdk.String(twinPassword())}); err != nil {
				return fmt.Errorf("twin console login of %s: %w", u.Name, err)
			}
		}
		if u.MFA {
			if _, err := ic.EnableMFADevice(ctx, &iam.EnableMFADeviceInput{UserName: name, AuthenticationCode1: sdk.String("123456"),
				AuthenticationCode2: sdk.String("654321"), SerialNumber: sdk.String("arn:aws:iam::" + twinAccount + ":mfa/" + u.Name)}); err != nil {
				return fmt.Errorf("twin MFA of %s: %w", u.Name, err)
			}
		}
		for _, k := range u.Keys {
			out, err := ic.CreateAccessKey(ctx, &iam.CreateAccessKeyInput{UserName: name})
			if err != nil {
				return fmt.Errorf("twin key of %s: %w", u.Name, err)
			}
			id := sdk.ToString(out.AccessKey.AccessKeyId)
			t.pair(k.ID, id)
			if k.Status == "Inactive" {
				if _, err := ic.UpdateAccessKey(ctx, &iam.UpdateAccessKeyInput{UserName: name, AccessKeyId: sdk.String(id),
					Status: "Inactive"}); err != nil {
					return fmt.Errorf("twin key status of %s: %w", u.Name, err)
				}
			}
		}
		for _, g := range u.Groups {
			if _, err := ic.AddUserToGroup(ctx, &iam.AddUserToGroupInput{UserName: name, GroupName: sdk.String(g)}); err != nil {
				t.differ("user %s: not added to group %s in the twin (%v)", u.Name, g, err)
			}
		}
		attach(u.Attached, func(a string) error {
			_, err := ic.AttachUserPolicy(ctx, &iam.AttachUserPolicyInput{UserName: name, PolicyArn: sdk.String(a)})
			return err
		}, "user "+u.Name)
		for _, p := range u.Inline {
			if _, err := ic.PutUserPolicy(ctx, &iam.PutUserPolicyInput{UserName: name, PolicyName: sdk.String(p.Name),
				PolicyDocument: sdk.String(p.Document)}); err != nil {
				t.differ("user %s: inline policy %s not rebuilt (%v)", u.Name, p.Name, err)
			}
		}
	}
	for _, r := range s.Roles {
		name := sdk.String(r.Name)
		if _, err := ic.CreateRole(ctx, &iam.CreateRoleInput{RoleName: name, Path: sdk.String(r.Path),
			AssumeRolePolicyDocument: sdk.String(r.Trust)}); err != nil {
			t.differ("role %s: not rebuilt in the twin (%v)", r.Name, err)
			continue
		}
		attach(r.Attached, func(a string) error {
			_, err := ic.AttachRolePolicy(ctx, &iam.AttachRolePolicyInput{RoleName: name, PolicyArn: sdk.String(a)})
			return err
		}, "role "+r.Name)
		for _, p := range r.Inline {
			if _, err := ic.PutRolePolicy(ctx, &iam.PutRolePolicyInput{RoleName: name, PolicyName: sdk.String(p.Name),
				PolicyDocument: sdk.String(p.Document)}); err != nil {
				t.differ("role %s: inline policy %s not rebuilt (%v)", r.Name, p.Name, err)
			}
		}
	}
	for _, b := range s.Buckets {
		cl := s3.NewFromConfig(t.cfg, func(o *s3.Options) { o.Region, o.UsePathStyle = b.Region, true })
		in := &s3.CreateBucketInput{Bucket: sdk.String(b.Name)}
		if b.Region != "" && b.Region != "us-east-1" {
			in.CreateBucketConfiguration = &s3types.CreateBucketConfiguration{LocationConstraint: s3types.BucketLocationConstraint(b.Region)}
		}
		if _, err := cl.CreateBucket(ctx, in); err != nil {
			return fmt.Errorf("twin bucket %s: %w", b.Name, err)
		}
		// A new bucket starts with Block Public Access on and ACLs off (as on AWS since 2023). The snapshot's
		// own settings go on last; until then the bucket must accept its public policy and ACL like the original.
		if _, err := cl.DeletePublicAccessBlock(ctx, &s3.DeletePublicAccessBlockInput{Bucket: sdk.String(b.Name)}); err != nil &&
			!strings.Contains(err.Error(), "NoSuchPublicAccessBlockConfiguration") {
			return fmt.Errorf("twin bucket %s: clear the default Block Public Access: %w", b.Name, err)
		}
		if len(b.ACLPublic) > 0 {
			if _, err := cl.PutBucketOwnershipControls(ctx, &s3.PutBucketOwnershipControlsInput{Bucket: sdk.String(b.Name),
				OwnershipControls: &s3types.OwnershipControls{Rules: []s3types.OwnershipControlsRule{
					{ObjectOwnership: s3types.ObjectOwnershipBucketOwnerPreferred}}}}); err != nil {
				t.differ("bucket %s: ACLs could not be turned on (%v)", b.Name, err)
			}
		}
		if b.Policy != "" {
			if _, err := cl.PutBucketPolicy(ctx, &s3.PutBucketPolicyInput{Bucket: sdk.String(b.Name), Policy: sdk.String(b.Policy)}); err != nil {
				t.differ("bucket %s: policy not rebuilt (%v)", b.Name, err)
			}
		}
		if acl := cannedACL(b.ACLPublic); acl != "" {
			if _, err := cl.PutBucketAcl(ctx, &s3.PutBucketAclInput{Bucket: sdk.String(b.Name), ACL: acl}); err != nil {
				t.differ("bucket %s: ACL not rebuilt (%v)", b.Name, err)
			}
		} else if len(b.ACLPublic) > 0 {
			t.differ("bucket %s: ACL %v has no canned equivalent; rebuilt without it", b.Name, b.ACLPublic)
		}
		if k := b.Block; k != nil {
			if _, err := cl.PutPublicAccessBlock(ctx, &s3.PutPublicAccessBlockInput{Bucket: sdk.String(b.Name),
				PublicAccessBlockConfiguration: &s3types.PublicAccessBlockConfiguration{BlockPublicAcls: sdk.Bool(k.BlockPublicAcls),
					IgnorePublicAcls: sdk.Bool(k.IgnorePublicAcls), BlockPublicPolicy: sdk.Bool(k.BlockPublicPolicy),
					RestrictPublicBuckets: sdk.Bool(k.RestrictPublicBuckets)}}); err != nil {
				return fmt.Errorf("twin Block Public Access of %s: %w", b.Name, err)
			}
		}
	}
	if k := s.AccountBlock; k != nil {
		if _, err := s3control.NewFromConfig(t.cfg).PutPublicAccessBlock(ctx, &s3control.PutPublicAccessBlockInput{
			AccountId: sdk.String(twinAccount), PublicAccessBlockConfiguration: &s3ctltypes.PublicAccessBlockConfiguration{
				BlockPublicAcls: sdk.Bool(k.BlockPublicAcls), IgnorePublicAcls: sdk.Bool(k.IgnorePublicAcls),
				BlockPublicPolicy: sdk.Bool(k.BlockPublicPolicy), RestrictPublicBuckets: sdk.Bool(k.RestrictPublicBuckets)}}); err != nil {
			return fmt.Errorf("twin account Block Public Access: %w", err)
		}
	}
	for _, r := range s.Regional {
		if err := t.region(ctx, r); err != nil {
			return err
		}
	}
	return nil
}

func cannedACL(grants []string) s3types.BucketCannedACL {
	switch strings.Join(grants, ",") {
	case "AllUsers:READ":
		return s3types.BucketCannedACLPublicRead
	case "AllUsers:READ,AllUsers:WRITE":
		return s3types.BucketCannedACLPublicReadWrite
	case "AuthenticatedUsers:READ":
		return s3types.BucketCannedACLAuthenticatedRead
	}
	return ""
}

func (t *AWSTwin) region(ctx context.Context, r aws.Region) error {
	ec := ec2.NewFromConfig(t.cfg, func(o *ec2.Options) { o.Region = r.Name })
	if r.EBSEncryption != nil {
		var err error
		if *r.EBSEncryption {
			_, err = ec.EnableEbsEncryptionByDefault(ctx, &ec2.EnableEbsEncryptionByDefaultInput{})
		} else {
			_, err = ec.DisableEbsEncryptionByDefault(ctx, &ec2.DisableEbsEncryptionByDefaultInput{})
		}
		if err != nil {
			return fmt.Errorf("twin EBS default encryption in %s: %w", r.Name, err)
		}
	}
	vpcs, err := ec.DescribeVpcs(ctx, &ec2.DescribeVpcsInput{Filters: []ec2types.Filter{{Name: sdk.String("is-default"), Values: []string{"true"}}}})
	if err != nil || len(vpcs.Vpcs) == 0 {
		return fmt.Errorf("twin default VPC in %s: %v", r.Name, err)
	}
	vpc := sdk.ToString(vpcs.Vpcs[0].VpcId)
	for _, g := range r.SecurityGroups {
		var id string
		if g.Name == "default" {
			out, err := ec.DescribeSecurityGroups(ctx, &ec2.DescribeSecurityGroupsInput{Filters: []ec2types.Filter{
				{Name: sdk.String("group-name"), Values: []string{"default"}}, {Name: sdk.String("vpc-id"), Values: []string{vpc}}}})
			if err != nil || len(out.SecurityGroups) == 0 {
				return fmt.Errorf("twin default security group in %s: %v", r.Name, err)
			}
			id = sdk.ToString(out.SecurityGroups[0].GroupId)
		} else {
			out, err := ec.CreateSecurityGroup(ctx, &ec2.CreateSecurityGroupInput{GroupName: sdk.String(g.Name),
				Description: sdk.String("securenetes twin of " + g.ID), VpcId: sdk.String(vpc)})
			if err != nil {
				return fmt.Errorf("twin security group %s: %w", g.ID, err)
			}
			id = sdk.ToString(out.GroupId)
		}
		t.pair(g.ID, id)
		if g.VPC != "" {
			t.pair(g.VPC, vpc)
		}
		for _, p := range g.Ingress {
			perm := ec2types.IpPermission{IpProtocol: sdk.String(p.Protocol)}
			if p.Protocol != "-1" {
				perm.FromPort, perm.ToPort = sdk.Int32(int32(p.From)), sdk.Int32(int32(p.To))
			}
			if strings.Contains(p.CIDR, ":") {
				perm.Ipv6Ranges = []ec2types.Ipv6Range{{CidrIpv6: sdk.String(p.CIDR)}}
			} else {
				perm.IpRanges = []ec2types.IpRange{{CidrIp: sdk.String(p.CIDR)}}
			}
			if _, err := ec.AuthorizeSecurityGroupIngress(ctx, &ec2.AuthorizeSecurityGroupIngressInput{GroupId: sdk.String(id),
				IpPermissions: []ec2types.IpPermission{perm}}); err != nil {
				return fmt.Errorf("twin rule on %s: %w", g.ID, err)
			}
		}
	}
	for _, i := range r.Instances {
		hop := int32(i.HopLimit)
		if hop == 0 {
			hop = 1
		}
		in := &ec2.RunInstancesInput{ImageId: sdk.String(twinAMI), InstanceType: ec2types.InstanceTypeT3Micro, MinCount: sdk.Int32(1),
			MaxCount: sdk.Int32(1), MetadataOptions: &ec2types.InstanceMetadataOptionsRequest{
				HttpTokens: ec2types.HttpTokensState(i.Tokens), HttpEndpoint: ec2types.InstanceMetadataEndpointState(i.Endpoint),
				HttpPutResponseHopLimit: sdk.Int32(hop)}}
		for _, g := range i.SGs {
			if tg := t.twin[g]; tg != "" {
				in.SecurityGroupIds = append(in.SecurityGroupIds, tg)
			}
		}
		out, err := ec.RunInstances(ctx, in)
		if err != nil || len(out.Instances) == 0 {
			return fmt.Errorf("twin instance %s: %v", i.ID, err)
		}
		t.pair(i.ID, sdk.ToString(out.Instances[0].InstanceId))
	}
	return nil
}

// ForTwin is the snapshot as the twin names things: twin account, keys, groups and instances. The heal script
// for the twin is made from it, so the twin runs the same heal as the real account, with its own IDs.
func (t *AWSTwin) ForTwin(s *aws.Snapshot) *aws.Snapshot {
	x := clone(s)
	x.Account = twinAccount
	for ui := range x.Users {
		for ki, k := range x.Users[ui].Keys {
			x.Users[ui].Keys[ki].ID = t.twin[k.ID]
		}
	}
	for ri := range x.Regional {
		for gi, g := range x.Regional[ri].SecurityGroups {
			x.Regional[ri].SecurityGroups[gi].ID = t.twin[g.ID]
		}
		for ii, i := range x.Regional[ri].Instances {
			x.Regional[ri].Instances[ii].ID = t.twin[i.ID]
		}
	}
	return x
}

// View reads the twin with the collector and names everything as the real account does. What the twin cannot
// hold (the root user, CloudTrail, key ages, instance states) is taken from the snapshot and said so.
func (t *AWSTwin) View(ctx context.Context, s *aws.Snapshot) (*aws.Snapshot, error) {
	got, err := aws.Collect(ctx, t.cfg, aws.Options{Regions: s.Regions, PathStyle: true})
	if err != nil {
		return nil, err
	}
	keys := map[string]aws.Key{}
	for _, u := range s.Users {
		for _, k := range u.Keys {
			keys[k.ID] = k
		}
	}
	got.Kind, got.Account, got.Partition, got.Taken, got.Root, got.Unread = s.Kind, s.Account, s.Partition, s.Taken, s.Root, s.Unread
	back := func(id string) string {
		if r := t.real[id]; r != "" {
			return r
		}
		return id
	}
	people := map[string]aws.User{}
	for _, u := range s.Users {
		people[u.Name] = u
	}
	for ui := range got.Users {
		// the twin cannot hold dates: when a user was made and last signed in come from the snapshot
		got.Users[ui].Created, got.Users[ui].LastSeen = people[got.Users[ui].Name].Created, people[got.Users[ui].Name].LastSeen
		for ki, k := range got.Users[ui].Keys {
			real := keys[back(k.ID)]
			got.Users[ui].Keys[ki].ID, got.Users[ui].Keys[ki].Created, got.Users[ui].Keys[ki].LastUsed = real.ID, real.Created, real.LastUsed
		}
		for ai, a := range got.Users[ui].Attached {
			got.Users[ui].Attached[ai] = back(a)
		}
	}
	for gi := range got.Groups {
		for ai, a := range got.Groups[gi].Attached {
			got.Groups[gi].Attached[ai] = back(a)
		}
	}
	for ri := range got.Roles {
		for ai, a := range got.Roles[ri].Attached {
			got.Roles[ri].Attached[ai] = back(a)
		}
	}
	for pi, p := range got.Policies {
		got.Policies[pi].ARN = back(p.ARN)
	}
	for ri := range got.Regional {
		var orig aws.Region
		for _, r := range s.Regional {
			if r.Name == got.Regional[ri].Name {
				orig = r
			}
		}
		got.Regional[ri].Trails, got.Regional[ri].TrailsRead = orig.Trails, orig.TrailsRead
		refs := map[string]aws.SG{}
		for _, g := range orig.SecurityGroups {
			refs[g.ID] = g
		}
		var sgs []aws.SG
		for _, g := range got.Regional[ri].SecurityGroups {
			o, ok := refs[back(g.ID)]
			if !ok {
				continue // twin-only (a default group the account does not have)
			}
			g.ID, g.VPC, g.GroupRefs = o.ID, o.VPC, o.GroupRefs
			sgs = append(sgs, g)
		}
		got.Regional[ri].SecurityGroups = sgs
		states := map[string]aws.Instance{}
		for _, i := range orig.Instances {
			states[i.ID] = i
		}
		for ii, i := range got.Regional[ri].Instances {
			o := states[back(i.ID)]
			got.Regional[ri].Instances[ii].ID, got.Regional[ri].Instances[ii].State = o.ID, o.State
			got.Regional[ri].Instances[ii].PublicIP = o.PublicIP
			for si, g := range i.SGs {
				got.Regional[ri].Instances[ii].SGs[si] = back(g)
			}
		}
	}
	return Normal(got), nil
}

func clone(s *aws.Snapshot) *aws.Snapshot {
	b, _ := json.Marshal(s)
	var x aws.Snapshot
	_ = json.Unmarshal(b, &x)
	return &x
}

// Normal sorts every list so two snapshots of the same account compare equal.
func Normal(s *aws.Snapshot) *aws.Snapshot {
	x := clone(s)
	sort.Strings(x.Regions)
	sort.Slice(x.Users, func(i, j int) bool { return x.Users[i].Name < x.Users[j].Name })
	for i := range x.Users {
		u := &x.Users[i]
		sort.Slice(u.Keys, func(a, b int) bool { return u.Keys[a].ID < u.Keys[b].ID })
		sort.Strings(u.Groups)
		sort.Strings(u.Attached)
		sort.Slice(u.Inline, func(a, b int) bool { return u.Inline[a].Name < u.Inline[b].Name })
		for k := range u.Inline {
			u.Inline[k].Document = canonJSON(u.Inline[k].Document)
		}
	}
	sort.Slice(x.Groups, func(i, j int) bool { return x.Groups[i].Name < x.Groups[j].Name })
	for i := range x.Groups {
		sort.Strings(x.Groups[i].Attached)
		for k := range x.Groups[i].Inline {
			x.Groups[i].Inline[k].Document = canonJSON(x.Groups[i].Inline[k].Document)
		}
	}
	sort.Slice(x.Roles, func(i, j int) bool { return x.Roles[i].Path+x.Roles[i].Name < x.Roles[j].Path+x.Roles[j].Name })
	for i := range x.Roles {
		x.Roles[i].Trust = canonJSON(x.Roles[i].Trust)
		sort.Strings(x.Roles[i].Attached)
		for k := range x.Roles[i].Inline {
			x.Roles[i].Inline[k].Document = canonJSON(x.Roles[i].Inline[k].Document)
		}
	}
	sort.Slice(x.Policies, func(i, j int) bool { return x.Policies[i].ARN < x.Policies[j].ARN })
	for i := range x.Policies {
		x.Policies[i].Document = canonJSON(x.Policies[i].Document)
	}
	sort.Slice(x.Buckets, func(i, j int) bool { return x.Buckets[i].Name < x.Buckets[j].Name })
	for i := range x.Buckets {
		x.Buckets[i].Policy = canonJSON(x.Buckets[i].Policy)
		x.Buckets[i].AWSPublic = nil // the twin does not answer this API; the rule reads the policy itself
	}
	sort.Slice(x.Regional, func(i, j int) bool { return x.Regional[i].Name < x.Regional[j].Name })
	for i := range x.Regional {
		r := &x.Regional[i]
		sort.Slice(r.SecurityGroups, func(a, b int) bool { return r.SecurityGroups[a].ID < r.SecurityGroups[b].ID })
		for k := range r.SecurityGroups {
			in := r.SecurityGroups[k].Ingress
			sort.Slice(in, func(a, b int) bool { return fmt.Sprint(in[a]) < fmt.Sprint(in[b]) })
		}
		sort.Slice(r.Instances, func(a, b int) bool { return r.Instances[a].ID < r.Instances[b].ID })
		for k := range r.Instances {
			sort.Strings(r.Instances[k].SGs)
		}
	}
	return x
}

func canonJSON(doc string) string {
	if doc == "" {
		return ""
	}
	var v any
	if json.Unmarshal([]byte(doc), &v) != nil {
		return doc
	}
	b, _ := json.Marshal(v)
	return string(b)
}

// RunHeal runs the heal script with the AWS CLI against the twin, with --apply.
func (m *Mirror) RunHeal(script string) (int, string, error) {
	dir, err := os.MkdirTemp("", "sn-aws-heal-")
	if err != nil {
		return 0, "", err
	}
	defer os.RemoveAll(dir)
	if err := os.WriteFile(filepath.Join(dir, "heal.sh"), []byte(script), 0o644); err != nil {
		return 0, "", err
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		return 0, "", err
	}
	c, out := m.run(5*time.Minute, "run", "--rm", "--network", m.Net, "--label", label, "-v", dir+":/w:ro",
		"-e", "AWS_ACCESS_KEY_ID=test", "-e", "AWS_SECRET_ACCESS_KEY=test", "-e", "AWS_DEFAULT_REGION=us-east-1",
		"-e", "AWS_ENDPOINT_URL=http://"+twinHost+":4566", "-e", "AWS_PAGER=", "--entrypoint", "sh", AWSCLIImage,
		"/w/heal.sh", "--apply")
	return c, out, nil
}

// ProveAWS rebuilds the account in the twin, checks the twin shows the same holes, runs the heal against it,
// reads it again, and checks the heal changed only what it declared. One proof per hole the heal closes.
func ProveAWS(m *Mirror, s *aws.Snapshot, src string) ([]*Proof, *AWSTwin, error) {
	return proveAWS(m, s, src, aws.Script)
}

func proveAWS(m *Mirror, s *aws.Snapshot, src string, heal func(*aws.Snapshot) string) ([]*Proof, *AWSTwin, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	region := "us-east-1"
	if len(s.Regions) > 0 {
		region = s.Regions[0]
	}
	t, err := m.StartAWSTwin(region)
	if err != nil {
		return nil, nil, err
	}
	defer m.stop(t.name) // the twin lives only for this proof
	if err := t.Rebuild(ctx, s); err != nil {
		return nil, t, err
	}
	before, err := t.View(ctx, s)
	if err != nil {
		return nil, t, err
	}
	key := func(f rules.Finding) string { return f.RuleID + "|" + f.Resource + "|" + f.Detail }
	inTwin := map[string]bool{}
	for _, f := range aws.Scan(before, src) {
		inTwin[key(f)] = true
	}
	for _, f := range aws.Scan(s, src) {
		if !inTwin[key(f)] {
			t.differ("the twin does not show %s on %s", f.RuleID, f.Resource)
		}
	}
	script := heal(t.ForTwin(s))
	code, out, err := m.RunHeal(script)
	if err != nil {
		return nil, t, err
	}
	after, err := t.View(ctx, s)
	if err != nil {
		return nil, t, err
	}
	left := map[string]bool{}
	for _, f := range aws.Scan(after, src) {
		left[key(f)] = true
	}
	// integrity: the twin after the heal must equal the twin before it with only the declared changes made
	want := Normal(before)
	steps := aws.Steps(want)
	for _, st := range steps {
		st.Effect(want)
	}
	want = Normal(want)
	health, why := "PASS", ""
	if code != 0 {
		health, why = "FAIL", "heal script failed: "+lastLines(out, 6)
	} else if d := diff(want, after); d != "" {
		health, why = "FAIL", "the heal changed something it did not declare: "+d
	}
	var proofs []*Proof
	for _, f := range aws.Scan(s, src) {
		if !f.Fixable {
			continue
		}
		var says []string
		for _, st := range steps {
			if st.Rule == f.RuleID && st.Target == f.Resource {
				says = append(says, st.Say)
			}
		}
		p := Proof{Target: "aws:" + s.Account, Hole: f.RuleID + " " + f.Resource, Heal: strings.Join(says, "; "),
			AttackBefore: "BLOCKED", AttackAfter: "WORKED", HealthAfter: health,
			Evidence: []string{"AWS API twin (LocalStack, no network): rebuilt from the snapshot and read back with the same " +
				"collector; the twin answers the AWS APIs but does not enforce access, so this proves the configuration, not an exploit"}}
		if inTwin[key(f)] {
			p.AttackBefore = "WORKED"
		}
		if !left[key(f)] {
			p.AttackAfter = "BLOCKED"
		}
		if why != "" {
			p.Evidence = append(p.Evidence, why)
		}
		proofs = append(proofs, p.seal())
	}
	return proofs, t, nil
}

func lastLines(s string, n int) string {
	l := strings.Split(strings.TrimSpace(s), "\n")
	if len(l) > n {
		l = l[len(l)-n:]
	}
	return strings.Join(l, " | ")
}

// diff names the first parts of two snapshots that differ, or "".
func diff(a, b *aws.Snapshot) string {
	if reflect.DeepEqual(a, b) {
		return ""
	}
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	var ma, mb map[string]any
	_ = json.Unmarshal(ja, &ma)
	_ = json.Unmarshal(jb, &mb)
	var parts []string
	for k := range ma {
		if !reflect.DeepEqual(ma[k], mb[k]) {
			x, _ := json.Marshal(ma[k])
			y, _ := json.Marshal(mb[k])
			parts = append(parts, fmt.Sprintf("%s: want %.300s got %.300s", k, x, y))
		}
	}
	sort.Strings(parts)
	return strings.Join(parts, "; ")
}
