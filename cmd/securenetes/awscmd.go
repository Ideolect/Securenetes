package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/smithy-go/logging"

	"github.com/mzpworkspace/securenetes/internal/aws"
)

// collectAWS reads one AWS account without changing it: IAM, S3, security groups, instances, EBS defaults and
// CloudTrail. The credentials come from the usual AWS places (profile, SSO, environment, instance role); the
// AWS managed policy SecurityAudit is enough. What cannot be read is listed, never shown as safe.
func collectAWS(c *ctx, args []string) (int, error) {
	o, err := parse(spec{strs: map[string]string{"out": ".", "profile": "", "region": ""},
		usage: "securenetes collect aws [--region ap-south-1[,us-east-1]|all] [--profile NAME] [--out DIR]"}, args, nil)
	if err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	load := []func(*config.LoadOptions) error{config.WithLogger(logging.Nop{})} // errors come back as SOLUTION lines
	if p := o.str("profile"); p != "" {
		load = append(load, config.WithSharedConfigProfile(p))
	}
	var regions []string
	for _, r := range strings.Split(o.str("region"), ",") {
		if r = strings.TrimSpace(r); r != "" {
			regions = append(regions, r)
		}
	}
	if len(regions) > 0 && regions[0] != "all" {
		load = append(load, config.WithRegion(regions[0]))
	} else if len(regions) > 0 {
		load = append(load, config.WithRegion("us-east-1")) // to list the account's regions
	}
	cfg, err := config.LoadDefaultConfig(ctx, load...)
	if err != nil {
		return 0, refuse("set up AWS credentials (aws configure, aws sso login or AWS_PROFILE), then run again.", err.Error())
	}
	s, err := aws.Collect(ctx, cfg, aws.Options{Regions: regions})
	var rf aws.Refusal
	if errors.As(err, &rf) {
		return 0, refuse(rf.Solution, rf.Problem)
	}
	if err != nil {
		return 0, err
	}
	if err := aws.Validate(s); err != nil {
		return 0, err
	}
	if err := os.MkdirAll(o.str("out"), 0o700); err != nil {
		return 0, err
	}
	dest := filepath.Join(o.str("out"), "aws-"+s.Account+aws.Suffix)
	if err := aws.Save(s, dest); err != nil {
		return 0, err
	}
	holes := aws.Scan(s, dest)
	fixable := 0
	for _, h := range holes {
		if h.Fixable {
			fixable++
		}
	}
	fmt.Fprintf(c.stdout, "SOLUTION: run `securenetes prove %s` to test the heal on a twin of this account, then "+
		"`securenetes on %s` for the whole loop.\n", dest, o.str("out"))
	fmt.Fprintf(c.stdout, "  read only: nothing in account %s changed; no secret key, password or token is in the snapshot (mode 0600)\n",
		s.Account)
	nSG, nInst := 0, 0
	for _, r := range s.Regional {
		nSG += len(r.SecurityGroups)
		nInst += len(r.Instances)
	}
	fmt.Fprintf(c.stdout, "  %d regions, %d users, %d roles, %d buckets, %d security groups, %d instances; %d holes (%d heal automatically)\n",
		len(s.Regions), len(s.Users), len(s.Roles), len(s.Buckets), nSG, nInst, len(holes), fixable)
	if len(s.Unread) > 0 {
		fmt.Fprintf(c.stdout, "  not readable with these credentials (%d, never reported as safe): attach SecurityAudit to read them\n",
			len(s.Unread))
		for i, u := range s.Unread {
			if i == 5 {
				fmt.Fprintf(c.stdout, "    ... and %d more (in the snapshot)\n", len(s.Unread)-5)
				break
			}
			fmt.Fprintf(c.stdout, "    %s\n", u)
		}
	}
	return exitOK, nil
}
