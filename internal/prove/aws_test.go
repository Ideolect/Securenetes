package prove

import (
	"os"
	"strings"
	"testing"

	"github.com/mzpworkspace/securenetes/internal/aws"
)

func TestPolicyARNMovesToTheTwinAccount(t *testing.T) {
	if got := policyARN("arn:aws:iam::123456789012:policy/team/deploy-all", twinAccount); got !=
		"arn:aws:iam::000000000000:policy/team/deploy-all" {
		t.Fatal(got)
	}
	if got := policyARN("arn:aws:iam::aws:policy/AdministratorAccess", twinAccount); got !=
		"arn:aws:iam::aws:policy/AdministratorAccess" {
		t.Fatal("AWS managed policies keep their ARN:", got)
	}
}

func TestCannedACLOnlyForExactGrants(t *testing.T) {
	if cannedACL([]string{"AllUsers:READ"}) != "public-read" || cannedACL([]string{"AllUsers:READ", "AllUsers:WRITE"}) != "public-read-write" {
		t.Fatal("public ACLs must rebuild as their canned ACL")
	}
	if cannedACL([]string{"AllUsers:FULL_CONTROL"}) != "" {
		t.Fatal("a grant with no canned ACL must be reported as a difference, not guessed")
	}
}

func TestNormalAndDiff(t *testing.T) {
	s, err := aws.Load("../../examples/aws/vulnerable/acme-shop.snaws.json")
	if err != nil {
		t.Fatal(err)
	}
	a, b := Normal(s), Normal(s)
	if d := diff(a, b); d != "" {
		t.Fatal("same snapshot must not differ:", d)
	}
	b.Regional[0].SecurityGroups[0].Ingress = nil
	if d := diff(a, b); !strings.HasPrefix(d, "regional:") {
		t.Fatal("a removed rule must show as a difference in regional:", d)
	}
}

// Real AWS twin: the account rebuilt in LocalStack on the isolated mirror network, read back by the same
// collector, healed by the real heal script through the AWS CLI, read again. Runs when SN_DOCKER_MIRROR=1.
func TestRealAWSTwin(t *testing.T) {
	if os.Getenv("SN_DOCKER_MIRROR") != "1" {
		t.Skip("set SN_DOCKER_MIRROR=1")
	}
	m, err := New("")
	if err != nil || !m.Available() {
		t.Fatal("docker not available")
	}
	if err := m.Open(); err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	s, err := aws.Load("../../examples/aws/vulnerable/acme-shop.snaws.json")
	if err != nil {
		t.Fatal(err)
	}
	proofs, twin, err := ProveAWS(m, s, "acme-shop.snaws.json")
	if err != nil {
		t.Fatal(err)
	}
	if twin != nil && len(twin.Differences) != 0 {
		t.Errorf("the twin must hold the same account: %v", twin.Differences)
	}
	got := map[string]bool{}
	for _, p := range proofs {
		got[strings.Fields(p.Hole)[0]] = true
		t.Logf("%s: attack %s -> %s, health %s | %s\n  %s", p.Hole, p.AttackBefore, p.AttackAfter, p.HealthAfter, p.Heal,
			strings.Join(p.Evidence, "\n  "))
		if !p.Proven {
			t.Errorf("not proven: %+v", p)
		}
	}
	for _, id := range []string{aws.WeakPasswords, aws.KeyUnused, aws.AccountBlockOff, aws.PublicBucket, aws.EBSUnencrypted,
		aws.OpenAdminPort, aws.IMDSv1} {
		if !got[id] {
			t.Errorf("no proof for %s", id)
		}
	}

	// The integrity gate: a heal that also changes something it did not declare (here: bob loses his console
	// login) must fail health, so none of its proofs ship.
	sneaky := func(x *aws.Snapshot) string {
		return aws.Script(x) + "run aws iam delete-login-profile --user-name bob\n"
	}
	proofs, _, err = proveAWS(m, s, "acme-shop.snaws.json", sneaky)
	if err != nil {
		t.Fatal(err)
	}
	if len(proofs) == 0 {
		t.Fatal("no proofs")
	}
	for _, p := range proofs {
		if p.Proven || p.HealthAfter != "FAIL" || !strings.Contains(strings.Join(p.Evidence, " "), "did not declare") {
			t.Fatalf("an undeclared change must fail health: %+v", p)
		}
	}
}
