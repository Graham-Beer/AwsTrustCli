package iamutil

import (
	"context"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/service/iam"
)

func UpdateAssumeRolePolicy(ctx context.Context, client *iam.Client, roleName, policy string) error {
	_, err := client.UpdateAssumeRolePolicy(ctx, &iam.UpdateAssumeRolePolicyInput{
		RoleName:       &roleName,
		PolicyDocument: &policy,
	})
	if err != nil {
		return fmt.Errorf("UpdateAssumeRolePolicy failed: %w", err)
	}
	return nil
}
