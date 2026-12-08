package jwt_middleware

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"log"
	"strings"
	"unicode/utf8"

	"github.com/agilezebra/jwt-middleware/logger"
)

// The operators that a single-key map in the require configuration can apply to the requirement it wraps.
const (
	andOperator      = "$and"
	orOperator       = "$or"
	wildcardOperator = "$wildcard"
	literalOperator  = "$literal"
)

// Requirement is the interface for a requirement that can be validated against a value.
type Requirement interface {
	Validate(value any, variables *TemplateVariables) error
}

// RequirementMap is a map of claim names to requirements.
type RequirementMap struct {
	claims map[string]ClaimRequirement
}

// ClaimRequirement is the requirement for one claim of a RequirementMap.
type ClaimRequirement struct {
	requirement Requirement
	wildcards   bool // If true, a claim name in the token is treated as a pattern when this claim is absent
}

// ValueRequirement is a requirement for a claim that is a known value.
type ValueRequirement struct {
	value     any
	wildcards bool // If true, strings and nested claim names in the token are treated as patterns
}

// TemplateRequirement is a dynamic requirement for a claim that uses a template that needs interpolating per request.
type TemplateRequirement struct {
	template  *template.Template
	wildcards bool // Passed on to the ValueRequirement created for each request
}

// OrRequirement is a requirement for a claim with a list of requirements, any one of which must match.
type OrRequirement struct {
	requirements []Requirement
}

// AndRequirement is a requirement for a claim with a list of requirements, all of which must match.
type AndRequirement struct {
	requirements []Requirement
}

// NewRequirement is the entry point for creating a new Requirement from the require map.
// wildcards sets whether claims in the token are treated as patterns or compared literally.
// A $wildcard or $literal operator within value overrides it for the requirement it wraps.
func NewRequirement(value any, group string, wildcards bool) Requirement {
	switch value := value.(type) {
	case []any:
		requirements := make([]Requirement, len(value))
		for index, value := range value {
			requirements[index] = NewRequirement(value, group, wildcards)
		}
		switch group {
		case orOperator:
			return OrRequirement{requirements: requirements}
		case andOperator:
			return AndRequirement{requirements: requirements}
		default:
			panic(fmt.Sprintf("unknown group: %s", group))
		}
	case map[string]any:
		operator, operand, ok := operation(value)
		if ok {
			switch operator {
			case andOperator, orOperator:
				return NewRequirement(operand, operator, wildcards)
			case wildcardOperator, literalOperator:
				return NewRequirement(operand, group, operator == wildcardOperator)
			default:
				panic(fmt.Sprintf("unknown operator: %s", operator))
			}
		}

		claims := make(map[string]ClaimRequirement, len(value))
		for claim, value := range value {
			// A $wildcard or $literal applied directly to the claim also decides how its name is matched
			value, wildcards := override(value, wildcards)
			claims[claim] = ClaimRequirement{requirement: NewRequirement(value, orOperator, wildcards), wildcards: wildcards}
		}
		return RequirementMap{claims: claims}
	case string:
		if strings.Contains(value, "{{") && strings.Contains(value, "}}") {
			return TemplateRequirement{
				template:  NewTemplate(value),
				wildcards: wildcards,
			}
		}
	}
	return ValueRequirement{value: value, wildcards: wildcards}
}

// operation returns the operator and operand of value if it is a map with a single key that has a leading "$".
func operation(value any) (string, any, bool) {
	operations, ok := value.(map[string]any)
	if ok && len(operations) == 1 {
		for operator, operand := range operations {
			if strings.HasPrefix(operator, "$") {
				return operator, operand, true
			}
		}
	}
	return "", nil, false
}

// override removes any $wildcard and $literal operators wrapping value and returns what they wrap and the
// setting of the innermost one, or value and wildcards unchanged if there are none.
func override(value any, wildcards bool) (any, bool) {
	operator, operand, ok := operation(value)
	if ok && (operator == wildcardOperator || operator == literalOperator) {
		return override(operand, operator == wildcardOperator)
	}
	return value, wildcards
}

// (RequirementMap) Validate is the entry point for validating a JWT claims map (which should be passed in converted to a map[string]any).
// It will also be called recursively for nested maps within.
func (requirement RequirementMap) Validate(value any, variables *TemplateVariables) error {
	claims, ok := value.(map[string]any)
	if !ok {
		return fmt.Errorf("value must be map[string]any; got %T", value)
	}

outer:
	for claim, required := range requirement.claims {
		value, ok := claims[claim]
		if ok {
			// Claim is present, simply validate it
			err := required.requirement.Validate(value, variables)
			if err != nil {
				return fmt.Errorf("%s: %w", claim, err)
			}
		} else {
			// Claim is not present, but a wildcard claim may match
			err := fmt.Errorf("claim is not present")
			if required.wildcards {
				for pattern, value := range claims {
					if wildcardMatch(pattern, claim) {
						err := required.requirement.Validate(value, variables)
						if err == nil {
							continue outer
						}
					}
				}
			}

			// Claim is not present and no wildcard match found, or a wildcard matched but claim is not valid
			return fmt.Errorf("%s: %w", claim, err)
		}
	}

	// All claims were validated successfully
	return nil
}

// (ValueRequirement)Validate checks value against the requirement, calling back to itself recursively for object and array values.
// variables is required in the interface and passed on recursively but ultimately ignored by ValueRequirement
// having been already interpolated by TemplateRequirement
func (requirement ValueRequirement) Validate(value any, variables *TemplateVariables) error {
	level, verbose := (*variables)["logUnauthorized"]
	switch value := value.(type) {
	case []any:
		for _, value := range value {
			err := requirement.Validate(value, variables)
			if err == nil {
				return nil
			}
		}
	case map[string]any:
		required, ok := requirement.value.(string)
		if ok {
			for claim := range value {
				if requirement.match(claim, required) {
					return nil // The required claim is a key of the object (possibly by wildcard); its nested value is irrelevant
				}
			}
		}
	case string:
		required, ok := requirement.value.(string)
		if ok {
			if requirement.match(value, required) {
				return nil
			}
			if verbose {
				logger.Log(level, "claim is not valid: require:%s got:%v", required, value)
			}
		}
	case json.Number:
		switch requirement.value.(type) {
		case int:
			converted, err := value.Int64()
			required := int64(requirement.value.(int))
			if err == nil && converted == required {
				return nil
			}
			if verbose {
				logger.Log(level, "claim is not valid: require:%d got:%v", required, value)
			}
		case float64:
			converted, err := value.Float64()
			required := requirement.value.(float64)
			if err == nil && converted == required {
				return nil
			}
			if verbose {
				logger.Log(level, "claim is not valid: require:%f got:%v", required, value)
			}
		default:
			log.Printf("unsupported requirement type for json.Number comparison: %T %v", requirement.value, requirement.value)
			return fmt.Errorf("unsupported requirement type for json.Number comparison")
		}
	}

	return fmt.Errorf("claim is not valid")
}

// match checks a string from the token against the required string: as a pattern if wildcards are enabled, otherwise literally.
func (requirement ValueRequirement) match(claim string, required string) bool {
	if requirement.wildcards {
		return wildcardMatch(claim, required)
	}
	return claim == required
}

// Validate interpolates the requirement template with the given variables and then delegates to ValueRequirement.
func (requirement TemplateRequirement) Validate(value any, variables *TemplateVariables) error {
	var buffer bytes.Buffer
	err := requirement.template.Execute(&buffer, variables)
	if err != nil {
		log.Printf("Error executing template: %s", err)
		return fmt.Errorf("claim is not valid") // return a generic error to avoid leaking information about the template
	}
	return ValueRequirement{value: buffer.String(), wildcards: requirement.wildcards}.Validate(value, variables)
}

// (OrRequirement) Validate checks if any of the values in the OR list match wth the value
func (requirement OrRequirement) Validate(value any, variables *TemplateVariables) error {
	for _, requirement := range requirement.requirements {
		err := requirement.Validate(value, variables)
		if err == nil {
			return err
		}
	}
	return fmt.Errorf("claim is not valid")
}

func (requirement AndRequirement) Validate(value any, variables *TemplateVariables) error {
	for _, requirement := range requirement.requirements {
		err := requirement.Validate(value, variables)
		if err != nil {
			return err
		}
	}
	return nil
}

// wildcardMatch checks if the claim pattern (which may contain wildcards) matches the required string.
func wildcardMatch(pattern string, required string) bool {
	return patternMatch(pattern, required) || pattern == fmt.Sprintf("*.%s", required)
}

// patternMatch checks if the whole of text matches the fnmatch-style pattern: "*" matches any run of characters,
// "?" any one character, "[...]" one character from a set and "\" makes the next character literal.
// It gives the same results as fnmatch.Match without flags, but both strings can be chosen by the caller
// (the pattern by the token, the text by the request through a template), so it must not backtrack
// exponentially as that does: only the most recent "*" is ever retried, which bounds the work to
// len(pattern) * len(text). It also rejects an unterminated "[" where fnmatch.Match can panic.
func patternMatch(pattern string, text string) bool {
	var retryPattern, retryText string
	retry := false
	for len(text) > 0 {
		if strings.HasPrefix(pattern, "*") {
			pattern = strings.TrimLeft(pattern, "*")
			if pattern == "" {
				return true
			}
			retry, retryPattern, retryText = true, pattern, text
		}
		character, size := utf8.DecodeRuneInString(text)
		rest, ok := elementMatch(pattern, character)
		if ok {
			pattern, text = rest, text[size:]
			continue
		}
		if !retry {
			return false
		}
		// Have the most recent "*" take one more character and try again from there
		_, size = utf8.DecodeRuneInString(retryText)
		retryText = retryText[size:]
		pattern, text = retryPattern, retryText
	}
	return strings.TrimLeft(pattern, "*") == ""
}

// elementMatch checks character against the first element of pattern, which must not be a "*".
// It returns the pattern that follows the element and whether the character matched it.
func elementMatch(pattern string, character rune) (string, bool) {
	if pattern == "" {
		return "", false
	}
	element, size := utf8.DecodeRuneInString(pattern)
	pattern = pattern[size:]
	switch element {
	case '?':
		return pattern, true
	case '[':
		return setMatch(pattern, character)
	case '\\':
		if pattern != "" {
			element, size = utf8.DecodeRuneInString(pattern)
			pattern = pattern[size:]
		}
	}
	return pattern, element == character
}

// setMatch checks character against the "[...]" set whose opening "[" has just been removed from pattern.
// It returns the pattern that follows the closing "]" and whether the character matched the set.
// A set may start with "!" or "^" to negate it and may contain ranges such as "a-z"; one without a closing "]" matches nothing.
func setMatch(pattern string, character rune) (string, bool) {
	negate := strings.HasPrefix(pattern, "!") || strings.HasPrefix(pattern, "^")
	if negate {
		pattern = pattern[1:]
	}
	matched := false
	for !matched && len(pattern) > 1 && pattern[0] != ']' {
		var first rune
		var ok bool
		first, pattern, ok = setMember(pattern, 1)
		if !ok {
			return "", false
		}
		if len(pattern) > 1 && pattern[0] == '-' && pattern[1] != ']' {
			var last rune
			last, pattern, ok = setMember(pattern[1:], 0)
			if !ok {
				return "", false
			}
			matched = first <= character && character <= last
		} else {
			matched = first == character
		}
	}
	// Skip the rest of the set
	for len(pattern) > 0 {
		member, size := utf8.DecodeRuneInString(pattern)
		pattern = pattern[size:]
		if member == '\\' && pattern != "" {
			_, size = utf8.DecodeRuneInString(pattern)
			pattern = pattern[size:]
		} else if member == ']' {
			return pattern, matched != negate
		}
	}
	return "", false
}

// setMember reads one character of a "[...]" set from the start of pattern, taking the character after a "\" literally.
// It returns the character and the pattern that follows it. It fails if a "\" is followed by no more than
// spare bytes of pattern, as the set then cannot be complete.
func setMember(pattern string, spare int) (rune, string, bool) {
	member, size := utf8.DecodeRuneInString(pattern)
	pattern = pattern[size:]
	if member == '\\' {
		if len(pattern) <= spare {
			return 0, "", false
		}
		member, size = utf8.DecodeRuneInString(pattern)
		pattern = pattern[size:]
	}
	return member, pattern, true
}
