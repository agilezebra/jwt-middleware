// These tests test only corner error cases in validate.go.
// Correctness of all validation functionality is tested in jwt_test.go.
package jwt_middleware

import (
	"math/rand"
	"strings"
	"testing"
	"time"

	"github.com/danwakefield/fnmatch"
)

func TestNewRequirement(tester *testing.T) {
	defer func() {
		if recover() == nil {
			tester.Fatal("NewRequirement() did not panic")
		}
	}()

	// This should panic
	NewRequirement([]any{"user", "admin"}, "$other", true)
}

func TestNewRequirementUnknownOperator(tester *testing.T) {
	defer func() {
		if recover() != "unknown operator: $wildcrad" {
			tester.Fatal("NewRequirement() did not panic with unknown operator")
		}
	}()

	// This should panic
	NewRequirement(map[string]any{"aud": map[string]any{"$wildcrad": "customer.example.com"}}, andOperator, false)
}

func TestValidatorMap(tester *testing.T) {
	variables := TemplateVariables{"authority": "test.example.com"}
	requirementMap := RequirementMap{claims: map[string]ClaimRequirement{"role": {requirement: ValueRequirement{value: "user"}}}}

	result := requirementMap.Validate(false, &variables)
	if result.Error() != "value must be map[string]any; got bool" {
		tester.Fatalf("RequirementMap.Validate() = %v; want error", result)
	}
}

func TestWildcardMatch(tester *testing.T) {
	long := strings.Repeat("a", 40)
	tests := []struct {
		name     string
		pattern  string
		required string
		expect   bool
	}{
		{"literal", "customer.example.com", "customer.example.com", true},
		{"literal mismatch", "other.example.com", "customer.example.com", false},
		{"single wildcard", "*.example.com", "customer.example.com", true},
		{"wildcard subdomain of required", "*.example.com", "example.com", true},
		{"many wildcards match", "*a*a*a*a*", long, true},
		{"all wildcards match", "*****", long, true},
		{"many wildcards backtracking", "*a*a*a*a*a*a*a*a*a*b", long, false},
		{"many wildcards mismatch against long required", "*a*a*a*a*a*a*a*a*ab", strings.Repeat("a", 5000), false},
		{"many wildcards match against long required", "*a*a*a*a*a*a*a*a*a", strings.Repeat("a", 5000), true},
		{"long pattern mismatch against long required", "*" + strings.Repeat("a", 5000) + "b", strings.Repeat("a", 5000), false},
		{"unterminated set with multibyte character", "[é", "é", false},
	}
	for _, test := range tests {
		tester.Run(test.name, func(tester *testing.T) {
			start := time.Now()
			result := wildcardMatch(test.pattern, test.required)
			elapsed := time.Since(start)
			if result != test.expect {
				tester.Errorf("wildcardMatch(%q, %q) = %v; want %v", test.pattern, test.required, result, test.expect)
			}
			if elapsed > 500*time.Millisecond {
				tester.Errorf("wildcardMatch(%q, %q) took %v", test.pattern, test.required, elapsed)
			}
		})
	}
}

func TestPatternMatch(tester *testing.T) {
	tests := []struct {
		name    string
		pattern string
		text    string
		expect  bool
	}{
		{"empty matches empty", "", "", true},
		{"empty does not match text", "", "a", false},
		{"text does not match empty", "a", "", false},
		{"wildcard matches empty", "*", "", true},
		{"repeated wildcards match empty", "**", "", true},
		{"wildcard matches everything", "*", "anything", true},
		{"wildcard needs following text", "*a", "", false},
		{"leading wildcard", "*.com", "example.com", true},
		{"trailing wildcard", "example.*", "example.com", true},
		{"wildcard retried after partial match", "*ab", "aab", true},
		{"wildcard retried over multibyte characters", "*éb", "éééb", true},
		{"two wildcards", "a*b*c", "a-b-b-c", true},
		{"two wildcards mismatch", "a*b*c", "a-b-b-d", false},
		{"pattern longer than text", "abc", "ab", false},
		{"text longer than pattern", "ab", "abc", false},
		{"question mark", "a?c", "abc", true},
		{"question mark matches multibyte character", "a?c", "aéc", true},
		{"question mark needs a character", "ab?", "ab", false},
		{"escaped wildcard is literal", `a\*`, "a*", true},
		{"escaped wildcard does not match text", `a\*`, "ab", false},
		{"escaped ordinary character", `\a`, "a", true},
		{"trailing escape is literal", `a\`, `a\`, true},
		{"set", "[abc]", "b", true},
		{"set mismatch", "[abc]", "d", false},
		{"set followed by text", "[abc]d", "bd", true},
		{"negated set", "[!abc]", "d", true},
		{"negated set with caret", "[^abc]", "a", false},
		{"range", "[a-c]", "b", true},
		{"range mismatch", "[a-c]", "d", false},
		{"dash before close is literal", "[a-]", "-", true},
		{"escaped close in set", `[\]]`, "]", true},
		{"escaped close skipped after match", `[a\]]b`, "ab", true},
		{"escaped end of range", `[a-\c]`, "b", true},
		{"wildcard in set is literal", "[*]", "*", true},
		{"wildcard in set does not match text", "[*]", "a", false},
		{"empty set matches nothing", "[]", "a", false},
		{"negated empty set matches anything", "[!]", "a", true},
		{"unterminated set", "[abc", "a", false},
		{"open bracket alone", "[", "[", false},
		{"unterminated negated set", "[!", "a", false},
		{"unterminated escape in set", `[\a`, "a", false},
		{"unterminated escaped end of range", `[a-\`, "a", false},
		{"unterminated set ending in escape", `[ab\`, "a", false},
	}
	for _, test := range tests {
		tester.Run(test.name, func(tester *testing.T) {
			result := patternMatch(test.pattern, test.text)
			if result != test.expect {
				tester.Errorf("patternMatch(%q, %q) = %v; want %v", test.pattern, test.text, result, test.expect)
			}
		})
	}
}

// fnmatchReference returns the result of fnmatch.Match, which patternMatch replaces, and whether it panicked instead.
func fnmatchReference(pattern string, text string) (result bool, panicked bool) {
	defer func() {
		panicked = recover() != nil
	}()
	return fnmatch.Match(pattern, text, 0), false
}

// TestPatternMatchAgreesWithFnmatch checks generated patterns against fnmatch.Match, whose behaviour patternMatch must keep.
func TestPatternMatchAgreesWithFnmatch(tester *testing.T) {
	random := rand.New(rand.NewSource(1))
	generate := func(alphabet []rune, limit int) string {
		characters := make([]rune, random.Intn(limit))
		for index := range characters {
			characters[index] = alphabet[random.Intn(len(alphabet))]
		}
		return string(characters)
	}
	patterns := []rune(`ab*?[]!^-\é`)
	texts := []rune(`ab-]\é`)
	compared := 0
	for range 200000 {
		pattern := generate(patterns, 10)
		text := generate(texts, 8)
		result := patternMatch(pattern, text)
		expect, panicked := fnmatchReference(pattern, text)
		if panicked {
			continue // fnmatch.Match indexes past the end of some unterminated sets; patternMatch must merely return
		}
		compared++
		if result != expect {
			tester.Fatalf("patternMatch(%q, %q) = %v; fnmatch.Match gives %v", pattern, text, result, expect)
		}
	}
	if compared < 150000 {
		tester.Fatalf("only %d of the generated patterns were compared", compared)
	}
}
