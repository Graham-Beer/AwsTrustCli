package diffcolor

import (
	"strings"

	"github.com/fatih/color"
)

// Colorize applies git-style coloring to a diff produced by go-cmp
func Colorize(diff string) string {
	lines := strings.Split(diff, "\n")
	out := make([]string, 0, len(lines))
	red := color.New(color.FgRed).SprintFunc()
	green := color.New(color.FgGreen).SprintFunc()
	for _, l := range lines {
		if strings.HasPrefix(l, "-") {
			out = append(out, red(l))
		} else if strings.HasPrefix(l, "+") {
			out = append(out, green(l))
		} else {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}
