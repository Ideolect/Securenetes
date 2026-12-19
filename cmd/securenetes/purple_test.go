package main

import (
	"bytes"
	"strings"
	"testing"
)

// The purple command refuses to run without a container, without a detection engine, or with a wait it cannot keep.
func TestPurpleCommandUsage(t *testing.T) {
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"purple"}, "missing arguments"},
		{[]string{"purple", "web"}, "--falco NAME"},
		{[]string{"purple", "web", "--falco", "f", "--wait", "20m"}, "--wait"},
		{[]string{"purple", "web", "--falco", "f", "--docker", " "}, "--docker"},
	} {
		var out, errb bytes.Buffer
		if code := run(c.args, &out, &errb); code == 0 || !strings.Contains(errb.String(), c.want) {
			t.Errorf("%v: code %d, stderr %q (want %q)", c.args, code, errb.String(), c.want)
		}
	}
}
