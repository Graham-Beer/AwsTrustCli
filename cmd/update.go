package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/google/go-cmp/cmp"
	"github.com/spf13/cobra"

	"awstrustctl/internal/iamutil"
	"awstrustctl/internal/trustpolicy"
	"awstrustctl/pkg/diffcolor"
)

var (
	flagRoleName string
	flagExternal string
	flagRemove   bool
	flagDryRun   bool
	flagDiff     bool
	flagColor    bool
)

var updateCmd = &cobra.Command{
	Use:   "update-role",
	Short: "Add or remove external IDs on a role trust policy",
	RunE:  runUpdate,
}

func init() {
	updateCmd.Flags().StringVar(&flagRoleName, "role-name", "", "IAM role name (required)")
	updateCmd.Flags().StringVar(&flagExternal, "external-id", "", "External IDs (comma separated) or repeat flag")
	updateCmd.Flags().BoolVar(&flagRemove, "remove", false, "Remove the external IDs instead of adding")
	updateCmd.Flags().BoolVar(&flagDryRun, "dry-run", false, "Do not send changes to AWS")
	updateCmd.Flags().BoolVar(&flagDiff, "diff", false, "Show diff instead of full JSON")
	updateCmd.Flags().BoolVar(&flagColor, "color", true, "Colorize diff output (git style)")

	updateCmd.MarkFlagRequired("role-name")
	updateCmd.MarkFlagRequired("external-id")
}

func runUpdate(cmd *cobra.Command, args []string) error {
	// parse external ids (comma separated)
	ids := parseExternalIDs(flagExternal)
	if len(ids) == 0 {
		return fmt.Errorf("no external IDs provided")
	}

	ctx := context.TODO()

	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		return fmt.Errorf("failed to load AWS config: %w", err)
	}

	iamClient := iam.NewFromConfig(cfg)

	roleOut, err := iamClient.GetRole(ctx, &iam.GetRoleInput{RoleName: &flagRoleName})
	if err != nil {
		return fmt.Errorf("failed to get role: %w", err)
	}

	decoded, err := url.QueryUnescape(*roleOut.Role.AssumeRolePolicyDocument)
	if err != nil {
		return fmt.Errorf("failed to decode assume role policy: %w", err)
	}

	var policy trustpolicy.TrustPolicyDocument
	if err := json.Unmarshal([]byte(decoded), &policy); err != nil {
		return fmt.Errorf("failed to unmarshal policy: %w", err)
	}

	origJSON, _ := json.MarshalIndent(policy, "", "  ")

	// apply updates across all statements
	reports := []string{}
	anyChanged := false
	for i := range policy.Statement {
		changed, report, err := trustpolicy.UpdateStatementWithIDs(&policy.Statement[i], ids, flagRemove)
		if err != nil {
			return fmt.Errorf("statement %d: %w", i, err)
		}
		reports = append(reports, fmt.Sprintf("[Statement %d] %s", i, report))
		if changed {
			anyChanged = true
		}
	}

	// Validate final JSON
	if err := trustpolicy.Validate(policy); err != nil {
		return fmt.Errorf("validation failed: %w", err)
	}

	updatedJSON, _ := json.MarshalIndent(policy, "", "  ")

	// Output
	for _, r := range reports {
		fmt.Println(r)
	}

	if flagDiff {
		d := cmp.Diff(string(origJSON), string(updatedJSON))
		if flagColor {
			fmt.Println(diffcolor.Colorize(d))
		} else {
			fmt.Println(d)
		}
	} else {
		fmt.Println("\n---- UPDATED POLICY ----")
		fmt.Println(string(updatedJSON))
	}

	if flagDryRun {
		fmt.Println("\n(DRY-RUN) No changes were sent to AWS.")
		return nil
	}

	if !anyChanged {
		fmt.Println("\nNo updates required. Policy already correct.")
		return nil
	}

	// submit update
	if err := iamutil.UpdateAssumeRolePolicy(ctx, iamClient, flagRoleName, string(updatedJSON)); err != nil {
		return fmt.Errorf("failed to update policy: %w", err)
	}

	fmt.Println("\nSuccessfully updated trust policy.")
	return nil
}

func parseExternalIDs(raw string) []string {
	// accept comma-separated or repeated flags (cobra will concatenate repeated flags with comma)
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}
