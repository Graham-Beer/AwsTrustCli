package cmd

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

var rootCmd = &cobra.Command{
	Use:   "awstrustctl",
	Short: "awstrustctl — manage AWS IAM trust policies",
	Long:  "awstrustctl is a small CLI to add/remove sts:ExternalId values across IAM trust policy statements.",
}

// Execute runs the root command
func Execute() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
}

func init() {
	rootCmd.AddCommand(updateCmd)
}
