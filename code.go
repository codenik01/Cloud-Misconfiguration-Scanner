// cloud-scanner.go
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/fatih/color"
	"github.com/manifoldco/promptui"
	"github.com/spf13/cobra"
)

type Scanner struct {
	ctx     context.Context
	cfg     aws.Config
	findings []Finding
}

type Finding struct {
	Timestamp   string `json:"timestamp"`
	Title       string `json:"title"`
	Description string `json:"description"`
	Severity    string `json:"severity"`
	Resource    string `json:"resource"`
	Remediation string `json:"remediation"`
}

type SeverityCount struct {
	High   int `json:"high"`
	Medium int `json:"medium"`
	Low    int `json:"low"`
}

var (
	red    = color.New(color.FgRed, color.Bold).SprintFunc()
	yellow = color.New(color.FgYellow).SprintFunc()
	blue   = color.New(color.FgBlue).SprintFunc()
	green  = color.New(color.FgGreen, color.Bold).SprintFunc()
	cyan   = color.New(color.FgCyan).SprintFunc()
)

func NewScanner(profile, region string) (*Scanner, error) {
	var cfg aws.Config
	var err error

	if profile != "" {
		cfg, err = config.LoadDefaultConfig(context.TODO(),
			config.WithRegion(region),
			config.WithSharedConfigProfile(profile),
		)
	} else {
		cfg, err = config.LoadDefaultConfig(context.TODO(),
			config.WithRegion(region),
		)
	}

	if err != nil {
		return nil, fmt.Errorf("failed to load AWS config: %w", err)
	}

	return &Scanner{
		ctx:     context.TODO(),
		cfg:     cfg,
		findings: []Finding{},
	}, nil
}

func (s *Scanner) AddFinding(title, desc, severity, resource, remediation string) {
	finding := Finding{
		Timestamp:   time.Now().Format(time.RFC3339),
		Title:       title,
		Description: desc,
		Severity:    severity,
		Resource:    resource,
		Remediation: remediation,
	}
	s.findings = append(s.findings, finding)

	switch severity {
	case "HIGH":
		fmt.Printf("%s [%s] %s\n", red("HIGH"), title, "\n")
	case "MEDIUM":
		fmt.Printf("%s [%s] %s\n", yellow("MEDIUM"), title, "\n")
	case "LOW":
		fmt.Printf("%s [%s] %s\n", blue("LOW"), title, "\n")
	}
	fmt.Printf("  Resource: %s\n  %s\n\n", resource, desc)
}

func (s *Scanner) ScanS3() {
	fmt.Println(cyan("🔍 Scanning S3 buckets..."))
	s3Client := s3.NewFromConfig(s.cfg)

	resp, err := s3Client.ListBuckets(s.ctx, &s3.ListBucketsInput{})
	if err != nil {
		fmt.Printf("❌ S3 access denied: %v\n", err)
		return
	}

	for _, bucket := range resp.Buckets {
		bucketName := *bucket.Name
		s.scanS3Bucket(bucketName)
	}
}

func (s *Scanner) scanS3Bucket(bucketName string) {
	s3Client := s3.NewFromConfig(s.cfg)

	// Check ACL
	acl, err := s3Client.GetBucketAcl(s.ctx, &s3.GetBucketAclInput{Bucket: &bucketName})
	if err == nil {
		for _, grant := range acl.Grants {
			if grant.Grantee != nil && grant.Grantee.URI != nil &&
				(*grant.Grantee.URI == "http://acs.amazonaws.com/groups/global/AllUsers" ||
					*grant.Grantee.URI == "http://acs.amazonaws.com/groups/global/AuthenticatedUsers") &&
				grant.Permission != nil && (*grant.Permission == "READ" || *grant.Permission == "FULL_CONTROL") {
				s.AddFinding(
					"Public S3 bucket via ACL",
					"Bucket ACL grants public read access",
					"HIGH",
					fmt.Sprintf("s3://%s", bucketName),
					"Remove public ACL grants from bucket",
				)
			}
		}
	}

	// Check Policy
	_, err = s3Client.GetBucketPolicy(s.ctx, &s3.GetBucketPolicyInput{Bucket: &bucketName})
	if err == nil {
		policy, _ := s3Client.GetBucketPolicy(s.ctx, &s3.GetBucketPolicyInput{Bucket: &bucketName})
		if policy.Policy != nil {
			s.checkS3Policy(bucketName, *policy.Policy)
		}
	}

	// Check Encryption
	encryption, err := s3Client.GetBucketEncryption(s.ctx, &s3.GetBucketEncryptionInput{Bucket: &bucketName})
	if err == nil {
		hasDefaultEncryption := false
		for _, rule := range encryption.ServerSideEncryptionConfiguration.Rules {
			if rule.ApplyServerSideEncryptionByDefault != nil {
				hasDefaultEncryption = true
				break
			}
		}
		if !hasDefaultEncryption {
			s.AddFinding(
				"S3 bucket without default encryption",
				"Bucket does not enforce server-side encryption",
				"MEDIUM",
				fmt.Sprintf("s3://%s", bucketName),
				"Enable default encryption on bucket",
			)
		}
	}
}

func (s *Scanner) checkS3Policy(bucketName, policy string) {
	// Simplified policy check - in production you'd want full JSON parsing
	if strings.Contains(policy, "\"Principal\":\"*\"") && (strings.Contains(policy, "s3:GetObject") || strings.Contains(policy, "\"Action\":\"*\"")) {
		s.AddFinding(
			"Public S3 bucket via policy",
			"Bucket policy allows public object access",
			"HIGH",
			fmt.Sprintf("s3://%s", bucketName),
			"Remove public statements from bucket policy",
		)
	}
}

func (s *Scanner) ScanEC2SecurityGroups() {
	fmt.Println(cyan("🔍 Scanning EC2 Security Groups..."))
	ec2Client := ec2.NewFromConfig(s.cfg)

	resp, err := ec2Client.DescribeSecurityGroups(s.ctx, &ec2.DescribeSecurityGroupsInput{})
	if err != nil {
		fmt.Printf("❌ EC2 access denied: %v\n", err)
		return
	}

	for _, sg := range resp.SecurityGroups {
		sgID := *sg.GroupId
		sgName := *sg.GroupName

		for _, perm := range sg.IpPermissions {
			ipRanges := s.getIpRanges(perm.IpRanges)
			fromPort := intValue(perm.FromPort)
			toPort := intValue(perm.ToPort)

			s.checkSecurityGroupRules(sgID, sgName, fromPort, toPort, ipRanges)
		}
	}
}

func (s *Scanner) getIpRanges(ranges []ec2.IpRange) []string {
	var ips []string
	for _, r := range ranges {
		if r.CidrIp != nil {
			ips = append(ips, *r.CidrIp)
		}
	}
	return ips
}

func intValue(i *int32) int {
	if i != nil {
		return int(*i)
	}
	return 0
}

func (s *Scanner) checkSecurityGroupRules(sgID, sgName string, fromPort, toPort int, ipRanges []string) {
	isPublic := contains(ipRanges, "0.0.0.0/0")

	// SSH
	if fromPort <= 22 && 22 <= toPort && isPublic {
		s.AddFinding(
			"Public SSH access allowed",
			fmt.Sprintf("Security Group %s (%s) allows SSH from 0.0.0.0/0", sgName, sgID),
			"HIGH",
			sgID,
			"Restrict SSH access to specific IP ranges",
		)
	}

	// RDP
	if fromPort <= 3389 && 3389 <= toPort && isPublic {
		s.AddFinding(
			"Public RDP access allowed",
			fmt.Sprintf("Security Group %s (%s) allows RDP from 0.0.0.0/0", sgName, sgID),
			"HIGH",
			sgID,
			"Restrict RDP access to specific IP ranges",
		)
	}

	// Common web ports
	riskyPorts := []int{80, 443, 8080, 3000, 5000}
	for _, port := range riskyPorts {
		if fromPort <= port && port <= toPort && isPublic {
			s.AddFinding(
				fmt.Sprintf("Public access to port %d", port),
				fmt.Sprintf("Security Group %s (%s) allows public access to port %d", sgName, sgID, port),
				"MEDIUM",
				sgID,
				fmt.Sprintf("Restrict port %d access to trusted IPs", port),
			)
		}
	}
}

func contains(slice []string, item string) bool {
	for _, s := range slice {
		if s == item {
			return true
		}
	}
	return false
}

func (s *Scanner) ScanIAM() {
	fmt.Println(cyan("🔍 Scanning IAM Policies..."))
	iamClient := iam.NewFromConfig(s.cfg)

	resp, err := iamClient.ListPolicies(s.ctx, &iam.ListPoliciesInput{Scope: aws.String("All")})
	if err != nil {
		fmt.Printf("❌ IAM access denied: %v\n", err)
		return
	}

	for _, policy := range resp.Policies {
		s.scanIAMPolicies(*policy.Arn, *policy.PolicyName)
	}
}

func (s *Scanner) scanIAMPolicies(policyArn, policyName string) {
	iamClient := iam.NewFromConfig(s.cfg)
	resp, err := iamClient.GetPolicyVersion(s.ctx, &iam.GetPolicyVersionInput{
		PolicyArn: &policyArn,
		VersionId: aws.String("v1"), // Use latest version
	})
	if err != nil {
		return
	}

	policyDoc := *resp.PolicyVersion.Document
	if strings.Contains(string(policyDoc), "\"Action\":\"*\"") || strings.Contains(string(policyDoc), "\"Resource\":\"*\"") {
		severity := "HIGH"
		if strings.Contains(string(policyDoc), "\"Action\":\"*\"") {
			severity = "HIGH"
		} else {
			severity = "MEDIUM"
		}

		s.AddFinding(
			"Overly permissive IAM policy",
			fmt.Sprintf("IAM policy '%s' grants wildcard permissions", policyName),
			severity,
			policyArn,
			"Use principle of least privilege - avoid wildcard actions/resources",
		)
	}
}

func (s *Scanner) ScanCloudTrail() {
	fmt.Println(cyan("🔍 Scanning CloudTrail..."))
	ctClient := cloudtrail.NewFromConfig(s.cfg)

	resp, err := ctClient.DescribeTrails(s.ctx, &cloudtrail.DescribeTrailsInput{})
	if err != nil {
		fmt.Printf("❌ CloudTrail access denied: %v\n", err)
		return
	}

	if len(resp.TrailList) == 0 {
		s.AddFinding(
			"No CloudTrail trails configured",
			"No audit logging trails found",
			"HIGH",
			"Account-wide",
			"Create CloudTrail trail with multi-region and log file validation",
		)
	} else {
		for _, trail := range resp.TrailList {
			if !*trail.IsMultiRegionTrail {
				s.AddFinding(
					"CloudTrail not multi-region",
					fmt.Sprintf("Trail '%s' is not multi-region", *trail.Name),
					"MEDIUM",
					*trail.Name,
					"Enable multi-region trail for complete audit coverage",
				)
			}
		}
	}
}

func (s *Scanner) RunScan(services []string) {
	fmt.Println(green("🚀 Starting Cloud Misconfiguration Scan"))
	fmt.Printf("Services: %v\n\n", services)

	availableServices := map[string]func(){
		"s3":         s.ScanS3,
		"ec2":        s.ScanEC2SecurityGroups,
		"iam":        s.ScanIAM,
		"cloudtrail": s.ScanCloudTrail,
	}

	for _, service := range services {
		if fn, ok := availableServices[service]; ok {
			fn()
		}
	}

	s.GenerateReport()
}

func (s *Scanner) GenerateReport() {
	counts := s.CountSeverities()
	
	fmt.Println()
	fmt.Println(green("📊 SCAN COMPLETE"))
	fmt.Printf("Total Findings: %d\n", len(s.findings))
	fmt.Printf("HIGH: %d | MEDIUM: %d | LOW: %d\n", counts.High, counts.Medium, counts.Low)

	timestamp := time.Now().Format("20060102_150405")
	reportFile := fmt.Sprintf("cloud_misconfig_report_%s.json", timestamp)
	
	report := map[string]interface{}{
		"scan_time": time.Now().Format(time.RFC3339),
		"findings":  s.findings,
	}

	data, _ := json.MarshalIndent(report, "", "  ")
	err := os.WriteFile(reportFile, data, 0644)
	if err != nil {
		fmt.Printf("❌ Failed to write report: %v\n", err)
		return
	}

	fmt.Printf("\n💾 Detailed report saved: %s\n", reportFile)

	if counts.High > 0 {
		fmt.Println(red(fmt.Sprintf("⚠️  ACTION REQUIRED: %d HIGH severity issues found!", counts.High)))
	} else {
		fmt.Println(green("✅ No critical misconfigurations detected!"))
	}
}

func (s *Scanner) CountSeverities() SeverityCount {
	counts := SeverityCount{}
	for _, f := range s.findings {
		switch f.Severity {
		case "HIGH":
			counts.High++
		case "MEDIUM":
			counts.Medium++
		case "LOW":
			counts.Low++
		}
	}
	return counts
}

func main() {
	var profile, region string
	var services []string

	rootCmd := &cobra.Command{
		Use:   "cloud-scanner",
		Short: "AWS Cloud Misconfiguration Scanner",
		Run: func(cmd *cobra.Command, args []string) {
			scanner, err := NewScanner(profile, region)
			if err != nil {
				fmt.Printf("❌ %v\n", err)
				os.Exit(1)
			}

			if len(services) == 0 {
				services = []string{"s3", "ec2", "iam", "cloudtrail"}
			}

			scanner.RunScan(services)
		},
	}

	rootCmd.Flags().StringVarP(&profile, "profile", "p", "", "AWS profile name")
	rootCmd.Flags().StringVarP(&region, "region", "r", "us-east-1", "AWS region")
	rootCmd.Flags().StringSliceVarP(&services, "services", "s", nil, "Services to scan (s3,ec2,iam,cloudtrail)")

	if err := rootCmd.Execute(); err != nil {
		os.Exit(1)
	}
}
