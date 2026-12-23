package message

import (
	"os"
	"regexp"
	"testing"
)

// A problem that is missing from AllProblems is refused although a program
// allows everything.
func TestAllProblems(t *testing.T) {
	source, err := os.ReadFile("problem.go")
	if err != nil {
		t.Fatal(err)
	}
	all := make(map[Problem]bool)
	for _, p := range AllProblems() {
		all[p] = true
	}
	for _, match := range regexp.MustCompile(`Problem = "(.*)"`).FindAllSubmatch(source, -1) {
		if p := Problem(match[1]); !all[p] {
			t.Errorf("%q is missing", p)
		}
		delete(all, Problem(match[1]))
	}
	if len(all) > 0 {
		t.Errorf("not found in the source: %v", all)
	}
}
