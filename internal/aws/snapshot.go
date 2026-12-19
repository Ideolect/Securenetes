// Package aws is the AWS pack: a read-only snapshot of an account (IAM, S3, EC2, CloudTrail), the holes in it,
// mapped to ATT&CK, and a heal script that changes the account only with --apply. Every heal is first run
// against an AWS API twin of the account (see internal/prove/aws.go).
package aws

import (
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Kind and Suffix name an AWS snapshot file.
const (
	Kind   = "securenetes.aws/v1"
	Suffix = ".snaws.json"
)

// Snapshot is what `securenetes collect aws` reads. It holds names, settings and policy documents; never a
// secret: access key IDs are identifiers, and no secret key, password or session token is read.
type Snapshot struct {
	Kind           string          `json:"kind"`
	Taken          string          `json:"taken"` // RFC 3339, also "now" for key age
	Account        string          `json:"account"`
	Partition      string          `json:"partition"`
	Regions        []string        `json:"regions"`
	Root           Root            `json:"root"`
	PasswordPolicy *PasswordPolicy `json:"password_policy"` // nil: the account has none
	Users          []User          `json:"users"`
	Groups         []Group         `json:"groups"`
	Roles          []Role          `json:"roles"`
	Policies       []Managed       `json:"policies"`                    // customer managed policies in use
	AccountBlock   *Block          `json:"account_public_access_block"` // nil: not set
	Buckets        []Bucket        `json:"buckets"`
	Regional       []Region        `json:"regional"`
	Unread         []string        `json:"unread"` // what could not be read; never shown as covered
}

// Root is the root user, from the account summary.
type Root struct {
	MFA        bool `json:"mfa"`
	AccessKeys bool `json:"access_keys"`
}

// PasswordPolicy is the IAM account password policy.
type PasswordPolicy struct {
	MinLength       int  `json:"min_length"`
	Symbols         bool `json:"symbols"`
	Numbers         bool `json:"numbers"`
	Uppercase       bool `json:"uppercase"`
	Lowercase       bool `json:"lowercase"`
	MaxAge          int  `json:"max_age"`
	ReusePrevention int  `json:"reuse_prevention"`
	AllowChange     bool `json:"allow_users_to_change"`
	HardExpiry      bool `json:"hard_expiry"`
}

// Key is an access key's metadata.
type Key struct {
	ID       string `json:"id"`
	Status   string `json:"status"` // Active | Inactive
	Created  string `json:"created"`
	LastUsed string `json:"last_used"` // "" when never used
}

// Policy is an inline policy.
type Policy struct {
	Name     string `json:"name"`
	Document string `json:"document"`
}

// Managed is a customer managed policy's default version.
type Managed struct {
	ARN      string `json:"arn"`
	Name     string `json:"name"`
	Document string `json:"document"`
}

// User is an IAM user.
type User struct {
	Name     string   `json:"name"`
	Created  string   `json:"created,omitempty"`
	LastSeen string   `json:"console_last_used,omitempty"` // "" when never used or unknown
	Console  bool     `json:"console"`                     // has a console password
	MFA      bool     `json:"mfa"`
	Keys     []Key    `json:"keys"`
	Groups   []string `json:"groups"`
	Attached []string `json:"attached"` // managed policy ARNs
	Inline   []Policy `json:"inline"`
}

// Group is an IAM group.
type Group struct {
	Name     string   `json:"name"`
	Attached []string `json:"attached"`
	Inline   []Policy `json:"inline"`
}

// Role is an IAM role.
type Role struct {
	Name     string   `json:"name"`
	Path     string   `json:"path"`
	Trust    string   `json:"trust"`
	Attached []string `json:"attached"`
	Inline   []Policy `json:"inline"`
}

// Block is an S3 Block Public Access setting.
type Block struct {
	BlockPublicAcls       bool `json:"block_public_acls"`
	IgnorePublicAcls      bool `json:"ignore_public_acls"`
	BlockPublicPolicy     bool `json:"block_public_policy"`
	RestrictPublicBuckets bool `json:"restrict_public_buckets"`
}

// All: every switch on.
func (b *Block) All() bool {
	return b != nil && b.BlockPublicAcls && b.IgnorePublicAcls && b.BlockPublicPolicy && b.RestrictPublicBuckets
}

// Bucket is an S3 bucket.
type Bucket struct {
	Name      string   `json:"name"`
	Region    string   `json:"region"`
	Block     *Block   `json:"public_access_block"`
	Policy    string   `json:"policy"`     // "" when none
	ACLPublic []string `json:"acl_public"` // grants to everyone: "AllUsers:READ", "AuthenticatedUsers:WRITE"
	AWSPublic *bool    `json:"aws_public"` // AWS's own policy status, when the API answered
}

// Region is what one region holds.
type Region struct {
	Name           string     `json:"name"`
	EBSEncryption  *bool      `json:"ebs_encryption_by_default"`
	SecurityGroups []SG       `json:"security_groups"`
	Instances      []Instance `json:"instances"`
	Trails         []Trail    `json:"trails"`
	TrailsRead     bool       `json:"trails_read"`
}

// SG is a security group and its ingress from address ranges (rules that name other groups are counted only).
type SG struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	VPC       string `json:"vpc"`
	Ingress   []Perm `json:"ingress"`
	GroupRefs int    `json:"group_refs"`
}

// Perm is one ingress rule from one address range.
type Perm struct {
	Protocol string `json:"protocol"` // tcp | udp | icmp | -1 (all)
	From     int    `json:"from"`
	To       int    `json:"to"`
	CIDR     string `json:"cidr"`
}

// Instance is an EC2 instance.
type Instance struct {
	ID       string   `json:"id"`
	Tokens   string   `json:"imds_tokens"` // required | optional
	Endpoint string   `json:"imds_endpoint"`
	HopLimit int      `json:"imds_hop_limit"`
	PublicIP bool     `json:"public_ip"`
	SGs      []string `json:"security_groups"`
	State    string   `json:"state"`
}

// Trail is a CloudTrail trail.
type Trail struct {
	Name        string `json:"name"`
	HomeRegion  string `json:"home_region"`
	MultiRegion bool   `json:"multi_region"`
	Logging     bool   `json:"logging"`
}

// maxSnapshotBytes bounds one snapshot file read into memory.
const maxSnapshotBytes = 64 << 20

func readSnapshotFile(p string) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxSnapshotBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxSnapshotBytes {
		return nil, fmt.Errorf("SOLUTION: %s is too large to be an AWS snapshot", p)
	}
	return b, nil
}

// Load reads and checks a snapshot file.
func Load(p string) (*Snapshot, error) {
	b, err := readSnapshotFile(p)
	if err != nil {
		return nil, err
	}
	var s Snapshot
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("SOLUTION: %s is not an AWS snapshot (re-run `securenetes collect aws`): %w", p, err)
	}
	if s.Kind != Kind {
		return nil, fmt.Errorf("SOLUTION: %s is not an AWS snapshot (kind %q, want %q)", p, s.Kind, Kind)
	}
	if err := Validate(&s); err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	return &s, nil
}

// Save writes a snapshot readable only by its owner, atomically.
func Save(s *Snapshot, p string) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp := p + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(b, '\n')); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, p)
}

// Find lists AWS snapshot files under the roots.
func Find(roots []string) []string {
	var out []string
	for _, r := range roots {
		fi, err := os.Stat(r)
		if err != nil {
			continue
		}
		if !fi.IsDir() {
			if strings.HasSuffix(r, Suffix) {
				out = append(out, r)
			}
			continue
		}
		_ = filepath.WalkDir(r, func(p string, e fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if e.IsDir() && (e.Name() == ".git" || e.Name() == "node_modules" || e.Name() == ".securenetes") {
				return fs.SkipDir
			}
			if !e.IsDir() && strings.HasSuffix(p, Suffix) {
				out = append(out, p)
			}
			return nil
		})
	}
	sort.Strings(out)
	return out
}

var (
	reAccount   = regexp.MustCompile(`^\d{12}$`)
	rePartition = regexp.MustCompile(`^aws(-cn|-us-gov|-iso[a-z-]*)?$`)
	reRegion    = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-\d{1,2}$`)
	reIAMName   = regexp.MustCompile(`^[A-Za-z0-9+=,.@_-]{1,128}$`)
	reIAMPath   = regexp.MustCompile(`^/([A-Za-z0-9+=,.@_-]+/)*$`)
	reKeyID     = regexp.MustCompile(`^[A-Z0-9]{16,128}$`)
	rePolicyARN = regexp.MustCompile(`^arn:aws(-cn|-us-gov|-iso[a-z-]*)?:iam::(aws|\d{12}):policy/([A-Za-z0-9+=,.@_-]+/)*[A-Za-z0-9+=,.@_-]{1,128}$`)
	reBucket    = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	reSG        = regexp.MustCompile(`^sg-[0-9a-f]{8,17}$`)
	reVPC       = regexp.MustCompile(`^(vpc-[0-9a-f]{8,17})?$`)
	reInstance  = regexp.MustCompile(`^i-[0-9a-f]{8,17}$`)
	reTrail     = regexp.MustCompile(`^[A-Za-z0-9._-]{3,128}$`)
	reSGName    = regexp.MustCompile(`^[\x20-\x7e]{1,255}$`)
)

// Validate refuses a snapshot that could do more than describe an account: its names and IDs end up in a
// shell script that runs with the account's credentials.
func Validate(s *Snapshot) error {
	bad := func(what, v string) error {
		return fmt.Errorf("SOLUTION: re-collect with `securenetes collect aws`; this snapshot has an invalid %s %q", what, v)
	}
	if !reAccount.MatchString(s.Account) {
		return bad("account ID", s.Account)
	}
	if !rePartition.MatchString(s.Partition) {
		return bad("partition", s.Partition)
	}
	for _, r := range s.Regions {
		if !reRegion.MatchString(r) {
			return bad("region", r)
		}
	}
	doc := func(d string) error {
		if d != "" && !json.Valid([]byte(d)) {
			return bad("policy document", d)
		}
		return nil
	}
	policies := func(attached []string, inline []Policy) error {
		for _, a := range attached {
			if !rePolicyARN.MatchString(a) {
				return bad("policy ARN", a)
			}
		}
		for _, p := range inline {
			if !reIAMName.MatchString(p.Name) {
				return bad("policy name", p.Name)
			}
			if err := doc(p.Document); err != nil {
				return err
			}
		}
		return nil
	}
	for _, u := range s.Users {
		if !reIAMName.MatchString(u.Name) {
			return bad("user name", u.Name)
		}
		for _, k := range u.Keys {
			if !reKeyID.MatchString(k.ID) || (k.Status != "Active" && k.Status != "Inactive") {
				return bad("access key", k.ID+" "+k.Status)
			}
		}
		for _, g := range u.Groups {
			if !reIAMName.MatchString(g) {
				return bad("group name", g)
			}
		}
		if err := policies(u.Attached, u.Inline); err != nil {
			return err
		}
	}
	for _, g := range s.Groups {
		if !reIAMName.MatchString(g.Name) {
			return bad("group name", g.Name)
		}
		if err := policies(g.Attached, g.Inline); err != nil {
			return err
		}
	}
	for _, r := range s.Roles {
		if !reIAMName.MatchString(r.Name) || !reIAMPath.MatchString(r.Path) {
			return bad("role", r.Path+r.Name)
		}
		if err := doc(r.Trust); err != nil {
			return err
		}
		if err := policies(r.Attached, r.Inline); err != nil {
			return err
		}
	}
	for _, m := range s.Policies {
		if !rePolicyARN.MatchString(m.ARN) || !reIAMName.MatchString(m.Name) {
			return bad("managed policy", m.ARN)
		}
		if err := doc(m.Document); err != nil {
			return err
		}
	}
	for _, b := range s.Buckets {
		if !reBucket.MatchString(b.Name) || strings.Contains(b.Name, "..") {
			return bad("bucket name", b.Name)
		}
		if b.Region != "" && !reRegion.MatchString(b.Region) {
			return bad("bucket region", b.Region)
		}
		if err := doc(b.Policy); err != nil {
			return err
		}
	}
	for _, r := range s.Regional {
		if !reRegion.MatchString(r.Name) {
			return bad("region", r.Name)
		}
		for _, g := range r.SecurityGroups {
			if !reSG.MatchString(g.ID) || !reVPC.MatchString(g.VPC) || !reSGName.MatchString(g.Name) {
				return bad("security group", g.ID)
			}
			for _, p := range g.Ingress {
				if _, _, err := net.ParseCIDR(p.CIDR); err != nil {
					return bad("CIDR", p.CIDR)
				}
				if p.Protocol != "tcp" && p.Protocol != "udp" && p.Protocol != "icmp" && p.Protocol != "icmpv6" && p.Protocol != "-1" {
					return bad("protocol", p.Protocol)
				}
				if p.From < -1 || p.From > 65535 || p.To < -1 || p.To > 65535 {
					return bad("port", fmt.Sprintf("%d-%d", p.From, p.To))
				}
			}
		}
		for _, i := range r.Instances {
			if !reInstance.MatchString(i.ID) || (i.Tokens != "required" && i.Tokens != "optional") ||
				i.HopLimit < 0 || i.HopLimit > 64 {
				return bad("instance", i.ID)
			}
			for _, g := range i.SGs {
				if !reSG.MatchString(g) {
					return bad("security group", g)
				}
			}
		}
		for _, t := range r.Trails {
			if !reTrail.MatchString(t.Name) {
				return bad("trail", t.Name)
			}
		}
	}
	return nil
}
