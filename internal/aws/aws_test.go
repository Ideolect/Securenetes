package aws

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
)

const (
	vulnerable = "../../examples/aws/vulnerable/acme-shop.snaws.json"
	hardened   = "../../examples/aws/hardened/acme-shop.snaws.json"
)

func load(t *testing.T, p string) *Snapshot {
	t.Helper()
	s, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func ids(s *Snapshot) map[string]int {
	out := map[string]int{}
	for _, f := range Scan(s, "x") {
		out[f.RuleID]++
	}
	return out
}

func TestVulnerableAccountShowsEveryRule(t *testing.T) {
	got := ids(load(t, vulnerable))
	for i := 1; i <= 17; i++ {
		id := fmt.Sprintf("AWS%03d", i)
		if got[id] == 0 {
			t.Errorf("%s not found in the vulnerable account", id)
		}
		if Technique[id] == "" {
			t.Errorf("%s has no ATT&CK technique", id)
		}
	}
}

func TestHardenedAccountIsClean(t *testing.T) {
	if f := Scan(load(t, hardened), "x"); len(f) != 0 {
		t.Fatalf("hardened account must have no holes, got %+v", f)
	}
}

// Every fixable hole is closed by a declared step, and no step touches a hole that is not fixable.
func TestHealClosesEveryFixableHole(t *testing.T) {
	s := load(t, vulnerable)
	before := Scan(s, "x")
	steps := Steps(s)
	if len(steps) == 0 {
		t.Fatal("no heal steps")
	}
	for _, st := range steps {
		st.Effect(s)
	}
	manual := 0
	for _, f := range before {
		if !f.Fixable {
			manual++
		}
	}
	after := Scan(s, "x")
	for _, f := range after {
		if f.Fixable {
			t.Errorf("still open after the heal: %s %s", f.RuleID, f.Resource)
		}
	}
	if len(after) != manual {
		t.Errorf("the heal must leave exactly the manual holes: %d left, %d manual", len(after), manual)
	}
}

func TestScriptIsADryRunByDefault(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "heal.sh")
	if err := os.WriteFile(p, []byte(Script(load(t, vulnerable))), 0o700); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(sh, p).CombinedOutput()
	if err != nil {
		t.Fatalf("dry run failed: %v\n%s", err, out)
	}
	for _, want := range []string{"would run: aws ec2 revoke-security-group-ingress", "would run: aws iam update-access-key",
		"would run: aws s3api put-public-access-block", "dry run: nothing changed"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("dry run output lacks %q:\n%s", want, out)
		}
	}
	// --apply without the AWS CLI stops before any change, with the way out
	cmd := exec.Command(sh, p, "--apply")
	cmd.Env = []string{"PATH=" + dir}
	out, err = cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "SOLUTION: install the AWS CLI") {
		t.Fatalf("--apply without aws must refuse: %v\n%s", err, out)
	}
}

func TestScriptChecksTheAccountBeforeApplying(t *testing.T) {
	sc := Script(load(t, vulnerable))
	if !strings.Contains(sc, `if [ "$ACCOUNT" != '123456789012' ]`) {
		t.Fatal("the heal must refuse credentials for another account")
	}
}

func TestValidateRefusesWhatCouldRunInAShell(t *testing.T) {
	bad := map[string]func(*Snapshot){
		"user":     func(s *Snapshot) { s.Users[0].Name = "alice;id" },
		"key":      func(s *Snapshot) { s.Users[0].Keys[0].ID = "AKIA$(id)" },
		"account":  func(s *Snapshot) { s.Account = "12345678901'" },
		"region":   func(s *Snapshot) { s.Regional[0].Name = "ap-south-1;id" },
		"bucket":   func(s *Snapshot) { s.Buckets[0].Name = "a$(id)b" },
		"sg":       func(s *Snapshot) { s.Regional[0].SecurityGroups[0].ID = "sg-0a1b2c3d;id" },
		"cidr":     func(s *Snapshot) { s.Regional[0].SecurityGroups[0].Ingress[0].CIDR = "0.0.0.0/0}]" },
		"protocol": func(s *Snapshot) { s.Regional[0].SecurityGroups[0].Ingress[0].Protocol = "tcp,IpRanges" },
		"instance": func(s *Snapshot) { s.Regional[0].Instances[0].ID = "i-0123456789abcdef0 --dry-run" },
		"policy":   func(s *Snapshot) { s.Roles[0].Trust = "{not json" },
	}
	for name, spoil := range bad {
		s := load(t, vulnerable)
		spoil(s)
		if err := Validate(s); err == nil || !strings.HasPrefix(err.Error(), "SOLUTION:") {
			t.Errorf("%s: a bad value must be refused with a SOLUTION, got %v", name, err)
		}
	}
}

func TestGlob(t *testing.T) {
	for _, c := range []struct {
		p, a string
		ok   bool
	}{{"*", "iam:PassRole", true}, {"iam:*", "iam:passrole", true}, {"iam:Put*Policy", "iam:putuserpolicy", true},
		{"iam:Put*Policy", "iam:putuserpolicyx", false}, {"iam:?assRole", "iam:passrole", true}, {"s3:*", "iam:passrole", false},
		{"iam:Get*", "iam:passrole", false}} {
		if glob(c.p, c.a) != c.ok {
			t.Errorf("glob(%q, %q) != %v", c.p, c.a, c.ok)
		}
	}
}

func TestTrustAndPublicEdgeCases(t *testing.T) {
	org := `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRole","Condition":{"StringEquals":{"aws:PrincipalOrgID":"o-1"}}}]}`
	if why := openTrust(org); why != "" {
		t.Fatal("an org condition narrows Principal *:", why)
	}
	gh := `{"Statement":[{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::1:oidc-provider/token.actions.githubusercontent.com"},` +
		`"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringLike":{"token.actions.githubusercontent.com:sub":"repo:o/r:*"}}}]}`
	if why := openTrust(gh); why != "" {
		t.Fatal("a sub condition limits GitHub OIDC:", why)
	}
	vpn := `{"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"*","Condition":{"IpAddress":{"aws:SourceIp":"10.0.0.0/8"}}}]}`
	if policyPublic(vpn) {
		t.Fatal("a source-IP condition is not public")
	}
	one := `{"Statement":{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"s3:*","Resource":"*"}}`
	if !policyPublic(one) {
		t.Fatal("a single (non-list) statement with AWS:* is public")
	}
}

func TestPrivEscSkipsAdminsAndScopedResources(t *testing.T) {
	scoped := `{"Statement":[{"Effect":"Allow","Action":"iam:PassRole","Resource":"arn:aws:iam::1:role/app"}]}`
	if got := privEsc(nil, nil, []Policy{{"p", scoped}}); got != "" {
		t.Fatal("PassRole on one named role is not escalation to admin:", got)
	}
	if got := privEsc(nil, []string{"arn:aws:iam::aws:policy/AdministratorAccess"}, []Policy{{"p",
		`{"Statement":[{"Effect":"Allow","Action":"iam:*","Resource":"*"}]}`}}); got != "" {
		t.Fatal("an admin is reported as admin (AWS005), not as escalation:", got)
	}
}

func TestOldSnapshotsWithoutDatesStillLoad(t *testing.T) {
	s := load(t, vulnerable)
	for i := range s.Users {
		s.Users[i].Created, s.Users[i].LastSeen = "", ""
	}
	if ids(s)[ConsoleIdle] != 0 {
		t.Fatal("no dates: idle console sign-in must not be guessed")
	}
}

func TestPermsReadsProtocolNumbers(t *testing.T) {
	p := ec2types.IpPermission{IpProtocol: sdk.String("6"), FromPort: sdk.Int32(22), ToPort: sdk.Int32(22),
		IpRanges: []ec2types.IpRange{{CidrIp: sdk.String("0.0.0.0/0")}}, Ipv6Ranges: []ec2types.Ipv6Range{{CidrIpv6: sdk.String("::/0")}}}
	got := perms(p)
	if len(got) != 2 || got[0] != (Perm{"tcp", 22, 22, "0.0.0.0/0"}) || got[1].CIDR != "::/0" {
		t.Fatalf("%+v", got)
	}
	all := perms(ec2types.IpPermission{IpProtocol: sdk.String("-1"), IpRanges: []ec2types.IpRange{{CidrIp: sdk.String("0.0.0.0/0")}}})
	if all[0].From != -1 || len(exposed(all[0])) != len(AdminPorts) {
		t.Fatal("all traffic opens every admin port")
	}
}
