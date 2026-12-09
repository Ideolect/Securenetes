package aws

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/mzpworkspace/securenetes/internal/rules"
)

// Rule IDs for AWS accounts, with the ATT&CK technique each one opens.
const (
	RootKeys        = "AWS001" // T1078.004 the root user has access keys
	RootNoMFA       = "AWS002" // T1078.004 the root user has no MFA
	ConsoleNoMFA    = "AWS003" // T1078.004 a console user has no MFA
	KeyUnused       = "AWS004" // T1078.004 an active key nobody used for 90 days
	UserAdmin       = "AWS005" // T1078.004 a long-lived user holds admin rights
	OpenTrust       = "AWS006" // T1199 a role anyone (or any GitHub repo) can assume
	PublicBucket    = "AWS007" // T1530 a bucket anyone on the internet can read or write
	AccountBlockOff = "AWS008" // T1530 account-wide S3 Block Public Access is not fully on
	OpenAdminPort   = "AWS009" // T1133 a security group opens an admin or database port to the internet
	IMDSv1          = "AWS010" // T1552.005 an instance answers metadata requests without a token (SSRF to keys)
	NoTrail         = "AWS011" // T1562.008 no multi-region CloudTrail is logging
	EBSUnencrypted  = "AWS012" // T1537 new volumes and snapshots are not encrypted by default
	WeakPasswords   = "AWS013" // T1110 the password policy allows short or reused passwords
	KeyNotRotated   = "AWS014" // T1078.004 an active key in use for over 90 days without rotation
	PrivEsc         = "AWS015" // T1098.003 a non-admin principal can make itself admin (IAM write on "*")
	DefaultSGOpen   = "AWS016" // T1021 the default security group lets traffic in (every new resource lands in it)
	ConsoleIdle     = "AWS017" // T1078.004 a console sign-in nobody used for 90 days
)

// Technique of each rule (also the heal plan in the intel catalog, aws.yaml).
var Technique = map[string]string{RootKeys: "T1078.004", RootNoMFA: "T1078.004", ConsoleNoMFA: "T1078.004",
	KeyUnused: "T1078.004", UserAdmin: "T1078.004", OpenTrust: "T1199", PublicBucket: "T1530", AccountBlockOff: "T1530",
	OpenAdminPort: "T1133", IMDSv1: "T1552.005", NoTrail: "T1562.008", EBSUnencrypted: "T1537", WeakPasswords: "T1110",
	KeyNotRotated: "T1078.004", PrivEsc: "T1098.003", DefaultSGOpen: "T1021", ConsoleIdle: "T1078.004"}

// ---------- policy documents ----------

type statement struct {
	Effect    string         `json:"Effect"`
	Principal any            `json:"Principal"`
	Action    any            `json:"Action"`
	Resource  any            `json:"Resource"`
	Condition map[string]any `json:"Condition"`
}

func statements(doc string) []statement {
	var d struct {
		Statement json.RawMessage `json:"Statement"`
	}
	if json.Unmarshal([]byte(doc), &d) != nil || len(d.Statement) == 0 {
		return nil
	}
	var list []statement
	if json.Unmarshal(d.Statement, &list) == nil {
		return list
	}
	var one statement
	if json.Unmarshal(d.Statement, &one) == nil {
		return []statement{one}
	}
	return nil
}

func strs(v any) []string {
	switch x := v.(type) {
	case string:
		return []string{x}
	case []any:
		var out []string
		for _, e := range x {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func hasAny(list []string, want ...string) bool {
	for _, x := range list {
		for _, w := range want {
			if strings.EqualFold(x, w) {
				return true
			}
		}
	}
	return false
}

// conditionKeys: the condition keys of a statement, lower case.
func conditionKeys(c map[string]any) []string {
	var out []string
	for _, v := range c {
		if m, ok := v.(map[string]any); ok {
			for k := range m {
				out = append(out, strings.ToLower(k))
			}
		}
	}
	return out
}

// narrowing condition keys: with one of these, "*" is limited to known accounts, networks or callers.
var narrowing = []string{"aws:sourceip", "aws:sourcevpc", "aws:sourcevpce", "aws:principalorgid", "aws:principalorgpaths",
	"aws:principalaccount", "aws:sourceaccount", "aws:sourcearn", "aws:principalarn", "aws:userid", "aws:username",
	"aws:sourceowner", "sts:externalid", "aws:sourceorgid", "aws:sourceorgpaths"}

func narrowed(c map[string]any) bool { return hasAny(conditionKeys(c), narrowing...) }

func anyone(p any) bool {
	if s, ok := p.(string); ok {
		return s == "*"
	}
	if m, ok := p.(map[string]any); ok {
		return hasAny(strs(m["AWS"]), "*")
	}
	return false
}

// policyPublic: a resource policy that lets anyone on the internet in.
func policyPublic(doc string) bool {
	for _, st := range statements(doc) {
		if st.Effect == "Allow" && anyone(st.Principal) && !narrowed(st.Condition) {
			return true
		}
	}
	return false
}

// openTrust: why a role's trust policy lets strangers assume it, or "".
func openTrust(doc string) string {
	for _, st := range statements(doc) {
		if st.Effect != "Allow" {
			continue
		}
		acts := strs(st.Action)
		if anyone(st.Principal) && !narrowed(st.Condition) && (hasAny(acts, "*", "sts:*") || anyAssume(acts)) {
			return "any AWS account can assume it (Principal \"*\" with no account, org or external-ID condition)"
		}
		if githubFederated(st.Principal) {
			sub := false
			for _, k := range conditionKeys(st.Condition) {
				sub = sub || strings.HasSuffix(k, ":sub")
			}
			if !sub {
				return "any GitHub repository can assume it (GitHub OIDC trust with no `sub` condition)"
			}
		}
	}
	return ""
}

// githubFederated: a trust in GitHub Actions' OIDC provider (by host or by provider ARN).
func githubFederated(p any) bool {
	m, ok := p.(map[string]any)
	if !ok {
		return false
	}
	for _, f := range strs(m["Federated"]) {
		if strings.HasSuffix(f, "token.actions.githubusercontent.com") {
			return true
		}
	}
	return false
}

func anyAssume(acts []string) bool {
	for _, a := range acts {
		if strings.HasPrefix(strings.ToLower(a), "sts:assumerole") {
			return true
		}
	}
	return false
}

func fullAdmin(doc string) bool {
	for _, st := range statements(doc) {
		if st.Effect == "Allow" && hasAny(strs(st.Action), "*", "*:*") && hasAny(strs(st.Resource), "*") &&
			len(st.Condition) == 0 {
			return true
		}
	}
	return false
}

func adminManaged(arn string) bool {
	return strings.HasSuffix(arn, ":policy/AdministratorAccess") || strings.HasSuffix(arn, ":policy/IAMFullAccess")
}

// adminVia: how a user gets admin rights, or "".
func adminVia(s *Snapshot, u User) string {
	docs := map[string]string{}
	for _, m := range s.Policies {
		docs[m.ARN] = m.Document
	}
	check := func(attached []string, inline []Policy, via string) string {
		for _, a := range attached {
			if adminManaged(a) || fullAdmin(docs[a]) {
				return fmt.Sprintf("%s policy %s", via, a[strings.LastIndex(a, "/")+1:])
			}
		}
		for _, p := range inline {
			if fullAdmin(p.Document) {
				return fmt.Sprintf("%s inline policy %s (Action \"*\" on Resource \"*\")", via, p.Name)
			}
		}
		return ""
	}
	if w := check(u.Attached, u.Inline, "attached"); w != "" {
		return w
	}
	for _, gn := range u.Groups {
		for _, g := range s.Groups {
			if g.Name == gn {
				if w := check(g.Attached, g.Inline, "group "+gn); w != "" {
					return w
				}
			}
		}
	}
	return ""
}

// escalation: IAM actions that let a principal grant itself any right (create or attach a policy, edit a trust,
// mint sign-ins for another user, or hand a role to a new instance or function).
var escalation = []string{"iam:createpolicyversion", "iam:setdefaultpolicyversion", "iam:attachuserpolicy",
	"iam:attachgrouppolicy", "iam:attachrolepolicy", "iam:putuserpolicy", "iam:putgrouppolicy", "iam:putrolepolicy",
	"iam:addusertogroup", "iam:updateassumerolepolicy", "iam:createaccesskey", "iam:createloginprofile",
	"iam:updateloginprofile", "iam:passrole"}

// glob matches an IAM action pattern ("iam:Put*", "*", "iam:?ass*") against an action, ignoring case.
func glob(pattern, action string) bool {
	p, a := strings.ToLower(pattern), strings.ToLower(action)
	for len(p) > 0 {
		switch p[0] {
		case '*':
			for i := 0; i <= len(a); i++ {
				if glob(p[1:], a[i:]) {
					return true
				}
			}
			return false
		case '?':
			if a == "" {
				return false
			}
		default:
			if a == "" || a[0] != p[0] {
				return false
			}
		}
		p, a = p[1:], a[1:]
	}
	return a == ""
}

// escalates: the escalation actions a policy allows on every resource.
func escalates(doc string) []string {
	var out []string
	for _, st := range statements(doc) {
		if st.Effect != "Allow" || !hasAny(strs(st.Resource), "*") || len(st.Condition) > 0 {
			continue
		}
		for _, pat := range strs(st.Action) {
			for _, e := range escalation {
				if glob(pat, e) {
					out = append(out, e)
				}
			}
		}
	}
	return out
}

// privEsc: the escalation actions of a principal that is not admin yet, joined, or "".
func privEsc(docs map[string]string, attached []string, inline []Policy) string {
	var acts []string
	for _, a := range attached {
		if adminManaged(a) || fullAdmin(docs[a]) {
			return ""
		}
		acts = append(acts, escalates(docs[a])...)
	}
	for _, p := range inline {
		if fullAdmin(p.Document) {
			return ""
		}
		acts = append(acts, escalates(p.Document)...)
	}
	sort.Strings(acts)
	var uniq []string
	for i, a := range acts {
		if i == 0 || a != acts[i-1] {
			uniq = append(uniq, a)
		}
	}
	return strings.Join(uniq, ", ")
}

const escalateSol = "Scope these IAM actions to named resources (or remove them) and add a permissions boundary; " +
	"only admins who assume a role with MFA should change IAM."

// ---------- network ----------

// AdminPorts are reachable services an internet scanner tries first. Unauthenticated by default: critical.
var AdminPorts = map[int]string{21: "FTP", 22: "SSH", 23: "Telnet", 445: "SMB", 1433: "SQL Server", 1521: "Oracle",
	2375: "Docker API", 2376: "Docker API (TLS)", 2379: "etcd", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
	5601: "Kibana", 5900: "VNC", 5984: "CouchDB", 6379: "Redis", 6443: "Kubernetes API", 8086: "InfluxDB",
	9042: "Cassandra", 9092: "Kafka", 9200: "Elasticsearch", 10250: "kubelet", 11211: "Memcached", 27017: "MongoDB"}

var noAuthByDefault = map[int]bool{2375: true, 2379: true, 6379: true, 9200: true, 10250: true, 11211: true, 27017: true,
	5984: true, 8086: true, 9042: true}

func world(cidr string) bool { return cidr == "0.0.0.0/0" || cidr == "::/0" }

// exposed: the admin ports a world rule opens, sorted.
func exposed(p Perm) []int {
	if !world(p.CIDR) || p.Protocol == "icmp" || p.Protocol == "icmpv6" {
		return nil
	}
	var out []int
	for port := range AdminPorts {
		if p.Protocol == "-1" || (port >= p.From && port <= p.To) {
			out = append(out, port)
		}
	}
	sort.Ints(out)
	return out
}

// ---------- scan ----------

func days(from, to string) int {
	a, err1 := time.Parse(time.RFC3339, from)
	b, err2 := time.Parse(time.RFC3339, to)
	if err1 != nil || err2 != nil {
		return -1
	}
	return int(b.Sub(a).Hours() / 24)
}

// keyIdle: (age, idle) in days of an active key; idle counts from the last use, or from creation if never used.
func keyIdle(s *Snapshot, k Key) (int, int) {
	age := days(k.Created, s.Taken)
	idle := age
	if k.LastUsed != "" {
		idle = days(k.LastUsed, s.Taken)
	}
	return age, idle
}

// unusedKey: an active key older than 90 days that nobody used for 90 days (safe to deactivate).
func unusedKey(s *Snapshot, k Key) bool {
	age, idle := keyIdle(s, k)
	return k.Status == "Active" && age >= 90 && idle >= 90
}

// publicWhy: why a bucket is open to the internet, or nil.
func publicWhy(s *Snapshot, b Bucket) []string {
	ab := s.AccountBlock
	restrict := (b.Block != nil && b.Block.RestrictPublicBuckets) || (ab != nil && ab.RestrictPublicBuckets)
	ignoreACL := (b.Block != nil && b.Block.IgnorePublicAcls) || (ab != nil && ab.IgnorePublicAcls)
	var why []string
	if (policyPublic(b.Policy) || (b.AWSPublic != nil && *b.AWSPublic)) && !restrict {
		why = append(why, "its bucket policy allows Principal \"*\"")
	}
	if len(b.ACLPublic) > 0 && !ignoreACL {
		why = append(why, "its ACL grants "+strings.Join(b.ACLPublic, ", "))
	}
	return why
}

func imdsOpen(i Instance) bool {
	return i.Tokens == "optional" && i.Endpoint != "disabled" && i.State != "terminated"
}

func ebsOff(r Region) bool { return r.EBSEncryption != nil && !*r.EBSEncryption }

func weakPolicy(p *PasswordPolicy) bool {
	return p == nil || p.MinLength < 14 || p.ReusePrevention < 24 || !(p.Symbols && p.Numbers && p.Uppercase && p.Lowercase)
}

// Res names a resource in findings.
func (s *Snapshot) Res(kind, name string) string { return "AWS/" + s.Account + "/" + kind + "/" + name }

// Scan finds the holes in one snapshot. src is the snapshot's file (for reports).
func Scan(s *Snapshot, src string) []rules.Finding {
	out := []rules.Finding{}
	add := func(id, title, sev, res, detail, sol string, fixable bool) {
		out = append(out, rules.Finding{RuleID: id, Title: title + " (" + Technique[id] + ")", Severity: sev,
			Resource: res, Detail: detail, Fixable: fixable, Solution: sol, Source: src})
	}
	acct := s.Res("account", s.Account)
	docs := map[string]string{}
	for _, m := range s.Policies {
		docs[m.ARN] = m.Document
	}
	if s.Root.AccessKeys {
		add(RootKeys, "Root user has access keys", "critical", acct, "the account summary shows root access keys",
			"Sign in as root, delete the root access keys (Security credentials), and use IAM roles instead.", false)
	}
	if !s.Root.MFA {
		add(RootNoMFA, "Root user has no MFA", "critical", acct, "the account summary shows no MFA on root",
			"Sign in as root and add a hardware or passkey MFA; keep root for break-glass only.", false)
	}
	for _, u := range s.Users {
		res := s.Res("user", u.Name)
		if u.Console && !u.MFA {
			add(ConsoleNoMFA, "Console user without MFA", "high", res, u.Name+" signs in to the console with a password only",
				"Turn on MFA for "+u.Name+" and attach a policy that denies everything without aws:MultiFactorAuthPresent.", false)
		}
		for _, k := range u.Keys {
			if k.Status != "Active" {
				continue
			}
			age, idle := keyIdle(s, k)
			switch {
			case unusedKey(s, k):
				add(KeyUnused, "Active access key nobody uses", "medium", res,
					fmt.Sprintf("%s key %s is %d days old and unused for %d days", u.Name, k.ID, age, idle),
					"Deactivate the key (auto-heal, reversible), delete it after a quiet week.", true)
			case age >= 90:
				add(KeyNotRotated, "Access key not rotated", "medium", res,
					fmt.Sprintf("%s key %s is %d days old and still in use", u.Name, k.ID, age),
					"Create a new key, move the caller to it (better: a role with short-lived credentials), then deactivate the old one.", false)
			}
		}
		if via := adminVia(s, u); via != "" {
			add(UserAdmin, "Long-lived user holds admin rights", "high", res, u.Name+" is admin through "+via,
				"Give admins a role they assume with MFA (IAM Identity Center); remove admin policies from the user.", false)
		} else if acts := privEsc(docs, u.Attached, u.Inline); acts != "" {
			add(PrivEsc, "Principal can make itself admin", "high", res, u.Name+" is allowed "+acts+" on every resource",
				escalateSol, false)
		}
		if u.Console {
			from := u.LastSeen
			if from == "" {
				from = u.Created
			}
			if idle := days(from, s.Taken); from != "" && idle >= 90 {
				add(ConsoleIdle, "Console sign-in nobody uses", "medium", res,
					fmt.Sprintf("%s can sign in to the console but has not for %d days", u.Name, idle),
					"Ask the owner of "+u.Name+", then remove the console sign-in (aws iam delete-login-profile).", false)
			}
		}
	}
	for _, g := range s.Groups {
		if acts := privEsc(docs, g.Attached, g.Inline); acts != "" {
			add(PrivEsc, "Principal can make itself admin", "high", s.Res("group", g.Name),
				"every member of group "+g.Name+" is allowed "+acts+" on every resource", escalateSol, false)
		}
	}
	for _, r := range s.Roles {
		role := s.Res("role", strings.TrimPrefix(r.Path, "/")+r.Name)
		if acts := privEsc(docs, r.Attached, r.Inline); acts != "" {
			add(PrivEsc, "Principal can make itself admin", "high", role, "role "+r.Name+" is allowed "+acts+" on every resource",
				escalateSol, false)
		}
		if why := openTrust(r.Trust); why != "" {
			add(OpenTrust, "Role anyone can assume", "critical", role, r.Name+": "+why,
				"Name the exact accounts or roles in the trust policy, add aws:PrincipalOrgID or sts:ExternalId, and for "+
					"GitHub OIDC require token.actions.githubusercontent.com:sub = repo:OWNER/REPO:ref:refs/heads/main.", false)
		}
	}
	for _, b := range s.Buckets {
		if why := publicWhy(s, b); len(why) > 0 {
			add(PublicBucket, "S3 bucket open to the internet", "critical", s.Res("s3", b.Name),
				b.Name+" is public: "+strings.Join(why, "; "),
				"Turn on Block Public Access for the bucket (auto-heal); serve a public site through CloudFront with "+
					"origin access control instead.", true)
		}
	}
	if !s.AccountBlock.All() {
		add(AccountBlockOff, "Account-wide S3 Block Public Access is off", "medium", acct,
			"a new or changed bucket can become public without anyone noticing",
			"Turn on all four account-level Block Public Access switches (auto-heal).", true)
	}
	trailsRead, trailOK := false, false
	for _, r := range s.Regional {
		trailsRead = trailsRead || r.TrailsRead
		for _, t := range r.Trails {
			trailOK = trailOK || (t.MultiRegion && t.Logging)
		}
		if ebsOff(r) {
			add(EBSUnencrypted, "EBS encryption by default is off", "medium", s.Res("region", r.Name),
				r.Name+": new volumes and their snapshots are stored unencrypted",
				"Turn on EBS encryption by default in "+r.Name+" (auto-heal; existing volumes keep their state).", true)
		}
		for _, g := range r.SecurityGroups {
			if g.Name == "default" && (len(g.Ingress) > 0 || g.GroupRefs > 0) {
				add(DefaultSGOpen, "Default security group lets traffic in", "medium", s.Res(r.Name, g.ID),
					fmt.Sprintf("%s (default group of %s) has %d address rules and %d group rules; anything launched without "+
						"its own group lands in it and can reach the rest", g.ID, g.VPC, len(g.Ingress), g.GroupRefs),
					"Give each workload its own security group, then remove every rule from the default group (CIS 5.4).", false)
			}
			for _, p := range g.Ingress {
				ports := exposed(p)
				if len(ports) == 0 {
					continue
				}
				sev, names := "high", []string{}
				for _, port := range ports {
					names = append(names, fmt.Sprintf("%d %s", port, AdminPorts[port]))
					if noAuthByDefault[port] || p.Protocol == "-1" {
						sev = "critical"
					}
				}
				what := strings.Join(names, ", ")
				if p.Protocol == "-1" {
					what = "all traffic"
				}
				add(OpenAdminPort, "Admin or database port open to the internet", sev, s.Res(r.Name, g.ID),
					fmt.Sprintf("%s (%s) allows %s from %s", g.ID, g.Name, what, p.CIDR),
					"Remove the world-open rule (auto-heal); allow only your VPN or office range, or reach the host through SSM.", true)
			}
		}
		for _, i := range r.Instances {
			if imdsOpen(i) {
				add(IMDSv1, "Instance metadata answers without a token (IMDSv1)", "high", s.Res(r.Name, i.ID),
					i.ID+" lets an SSRF in any app on it read the instance role's credentials",
					"Require IMDSv2 tokens on the instance (auto-heal) and in the launch template.", true)
			}
		}
	}
	if trailsRead && !trailOK {
		add(NoTrail, "No multi-region CloudTrail is logging", "high", acct,
			"API calls in this account are not recorded in every region",
			"Create one multi-region trail with log file validation into a locked bucket (or an organization trail).", false)
	}
	if p := s.PasswordPolicy; weakPolicy(p) {
		d := "no password policy: IAM accepts 8-character passwords with no reuse limit"
		if p != nil {
			d = fmt.Sprintf("minimum length %d, reuse prevention %d, all character classes required: %v", p.MinLength,
				p.ReusePrevention, p.Symbols && p.Numbers && p.Uppercase && p.Lowercase)
		}
		add(WeakPasswords, "Weak IAM password policy", "medium", acct, d,
			"Require at least 14 characters, all character classes and no reuse of the last 24 passwords (auto-heal).", true)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if rules.SeverityOrder[a.Severity] != rules.SeverityOrder[b.Severity] {
			return rules.SeverityOrder[a.Severity] > rules.SeverityOrder[b.Severity]
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		return a.Resource+a.Detail < b.Resource+b.Detail
	})
	return out
}
