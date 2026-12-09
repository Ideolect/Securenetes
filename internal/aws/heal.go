package aws

import (
	"fmt"
	"strings"
)

// Step is one change of the heal, in the order the script makes it.
type Step struct {
	Rule   string          // AWS0xx it closes
	Target string          // the finding's resource
	Say    string          // what it does, for people
	Sh     string          // the aws CLI call (idempotent)
	Effect func(*Snapshot) // the change it is allowed to make (the twin's integrity gate compares against it)
}

func q(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

const allBlocked = "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"

// Strong is the password policy the heal sets: at least CIS, never weaker than what the account has.
func Strong(p *PasswordPolicy) PasswordPolicy {
	n := PasswordPolicy{MinLength: 14, Symbols: true, Numbers: true, Uppercase: true, Lowercase: true, ReusePrevention: 24,
		AllowChange: true}
	if p != nil {
		n.MinLength = max(n.MinLength, p.MinLength)
		n.ReusePrevention = max(n.ReusePrevention, p.ReusePrevention)
		n.MaxAge, n.HardExpiry = p.MaxAge, p.HardExpiry
	}
	return n
}

func ipPermissions(p Perm) string {
	r := "IpRanges=[{CidrIp=" + p.CIDR + "}]"
	if strings.Contains(p.CIDR, ":") {
		r = "Ipv6Ranges=[{CidrIpv6=" + p.CIDR + "}]"
	}
	if p.Protocol == "-1" {
		return "IpProtocol=-1," + r
	}
	return fmt.Sprintf("IpProtocol=%s,FromPort=%d,ToPort=%d,%s", p.Protocol, p.From, p.To, r)
}

// Steps builds the heal for the fixable holes in s, walking the snapshot with the same tests Scan uses.
func Steps(s *Snapshot) []Step {
	var st []Step
	add := func(rule, target, say, sh string, effect func(*Snapshot)) {
		st = append(st, Step{rule, target, say, sh, effect})
	}
	if weakPolicy(s.PasswordPolicy) {
		n := Strong(s.PasswordPolicy)
		cmd := fmt.Sprintf("run aws iam update-account-password-policy --minimum-password-length %d --require-symbols "+
			"--require-numbers --require-uppercase-characters --require-lowercase-characters --password-reuse-prevention %d "+
			"--allow-users-to-change-password", n.MinLength, n.ReusePrevention)
		if n.MaxAge > 0 {
			cmd += fmt.Sprintf(" --max-password-age %d", n.MaxAge)
		}
		if n.HardExpiry {
			cmd += " --hard-expiry"
		}
		add(WeakPasswords, s.Res("account", s.Account), "require strong, non-reused IAM passwords", cmd,
			func(x *Snapshot) { x.PasswordPolicy = &n })
	}
	for ui, u := range s.Users {
		for ki, k := range u.Keys {
			if unusedKey(s, k) {
				ui, ki := ui, ki
				add(KeyUnused, s.Res("user", u.Name), "deactivate unused key "+k.ID+" of "+u.Name,
					fmt.Sprintf("run aws iam update-access-key --user-name %s --access-key-id %s --status Inactive", q(u.Name), q(k.ID)),
					func(x *Snapshot) { x.Users[ui].Keys[ki].Status = "Inactive" })
			}
		}
	}
	if !s.AccountBlock.All() {
		add(AccountBlockOff, s.Res("account", s.Account), "block public access for every bucket in the account",
			fmt.Sprintf("run aws s3control put-public-access-block --account-id %s --public-access-block-configuration %s",
				q(s.Account), allBlocked),
			func(x *Snapshot) { x.AccountBlock = &Block{true, true, true, true} })
	}
	for bi, b := range s.Buckets {
		if len(publicWhy(s, b)) == 0 {
			continue
		}
		bi := bi
		region := ""
		if b.Region != "" {
			region = " --region " + q(b.Region)
		}
		add(PublicBucket, s.Res("s3", b.Name), "block public access on bucket "+b.Name,
			fmt.Sprintf("run aws s3api put-public-access-block%s --bucket %s --public-access-block-configuration %s",
				region, q(b.Name), allBlocked),
			func(x *Snapshot) { x.Buckets[bi].Block = &Block{true, true, true, true} })
	}
	for ri, r := range s.Regional {
		ri := ri
		if ebsOff(r) {
			on := true
			add(EBSUnencrypted, s.Res("region", r.Name), "encrypt new EBS volumes by default in "+r.Name,
				"run aws ec2 enable-ebs-encryption-by-default --region "+q(r.Name),
				func(x *Snapshot) { x.Regional[ri].EBSEncryption = &on })
		}
		for gi, g := range r.SecurityGroups {
			for _, p := range g.Ingress {
				if len(exposed(p)) == 0 {
					continue
				}
				gi, p := gi, p
				add(OpenAdminPort, s.Res(r.Name, g.ID), fmt.Sprintf("remove %s from %s on %s", portsText(p), p.CIDR, g.ID),
					fmt.Sprintf("gone_ok aws ec2 revoke-security-group-ingress --region %s --group-id %s --ip-permissions %s",
						q(r.Name), q(g.ID), q(ipPermissions(p))),
					func(x *Snapshot) {
						x.Regional[ri].SecurityGroups[gi].Ingress = without(x.Regional[ri].SecurityGroups[gi].Ingress, p)
					})
			}
		}
		for ii, i := range r.Instances {
			if !imdsOpen(i) {
				continue
			}
			ii := ii
			hop := i.HopLimit
			if hop == 0 {
				hop = 1
			}
			add(IMDSv1, s.Res(r.Name, i.ID), "require IMDSv2 tokens on "+i.ID,
				fmt.Sprintf("run aws ec2 modify-instance-metadata-options --region %s --instance-id %s --http-tokens required "+
					"--http-endpoint enabled --http-put-response-hop-limit %d", q(r.Name), q(i.ID), hop),
				func(x *Snapshot) {
					x.Regional[ri].Instances[ii].Tokens = "required"
					x.Regional[ri].Instances[ii].Endpoint = "enabled"
					x.Regional[ri].Instances[ii].HopLimit = hop
				})
		}
	}
	return st
}

func portsText(p Perm) string {
	if p.Protocol == "-1" {
		return "all traffic"
	}
	var names []string
	for _, port := range exposed(p) {
		names = append(names, fmt.Sprintf("%d %s", port, AdminPorts[port]))
	}
	return strings.Join(names, ", ")
}

func without(list []Perm, p Perm) []Perm {
	var out []Perm
	for _, x := range list {
		if x != p {
			out = append(out, x)
		}
	}
	return out
}

// Script is the heal for the real account: a dry run by default; `--apply` makes the changes, and only with
// credentials for the account the snapshot came from.
func Script(s *Snapshot) string {
	steps := Steps(s)
	var b strings.Builder
	fmt.Fprintf(&b, `#!/bin/sh
# Securenetes heal for AWS account %s, made from the snapshot taken %s.
# Every change below was first run against an AWS API twin of this account.
# Dry run:  sh heal.sh             (shows each change; needs no credentials)
# Apply:    sh heal.sh --apply     (needs your approval: it changes the live account)
set -eu
APPLY=0
[ "${1:-}" = "--apply" ] && APPLY=1
say() { echo "== $*"; }
run() { if [ "$APPLY" = 1 ]; then "$@"; else echo "would run: $*"; fi; }
gone_ok() {
  if [ "$APPLY" = 0 ]; then echo "would run: $*"; return 0; fi
  if out=$("$@" 2>&1); then return 0; fi
  case "$out" in *NotFound*|*"does not exist"*) echo "already gone: $*"; return 0;; esac
  echo "$out" >&2; return 1
}
if [ "$APPLY" = 1 ]; then
  command -v aws >/dev/null || { echo "SOLUTION: install the AWS CLI v2, then run again" >&2; exit 2; }
  ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
  if [ "$ACCOUNT" != %s ]; then
    echo "SOLUTION: these credentials are for account $ACCOUNT; this heal is for %s. Switch profile (AWS_PROFILE) and run again." >&2
    exit 2
  fi
fi
`, s.Account, s.Taken, q(s.Account), s.Account)
	if len(steps) == 0 {
		b.WriteString("say 'nothing to heal automatically in this account'\n")
		return b.String()
	}
	for _, st := range steps {
		fmt.Fprintf(&b, "say %s\n%s\n", q(st.Rule+": "+st.Say), st.Sh)
	}
	b.WriteString(`if [ "$APPLY" = 1 ]; then say "healed"; else say "dry run: nothing changed (add --apply)"; fi` + "\n")
	return b.String()
}
