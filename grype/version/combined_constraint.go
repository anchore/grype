package version

import (
	"fmt"
	"strings"
)

func CombineConstraints(constraints ...Constraint) Constraint {
	constraints = uniqueConstraints(constraints...)

	if len(constraints) == 0 {
		return nil
	}
	if len(constraints) == 1 {
		return constraints[0]
	}

	return combinedConstraint{
		OrOperands: constraints,
	}
}

type combinedConstraint struct {
	OrOperands []Constraint
}

func (c combinedConstraint) String() string {
	return fmt.Sprintf("%s (%s)", c.Value(), strings.ToLower(c.Format().String()))
}

func (c combinedConstraint) Value() string {
	// TODO: there is room for improvement here to make this more readable (filter out redundant constraints... e.g. <1.0 || < 2.0 should just be < 2.0)
	var str string
	for i, op := range c.OrOperands {
		if i > 0 {
			str += " || "
		}
		str += op.Value()
	}
	return str
}

func (c combinedConstraint) Format() Format {
	format := UnknownFormat
	if len(c.OrOperands) > 0 {
		format = c.OrOperands[0].Format()
	}
	return format
}

func (c combinedConstraint) Satisfied(version *Version) (bool, error) {
	if version == nil {
		return false, fmt.Errorf("cannot evaluate combined constraint with nil version")
	}

	for _, op := range c.OrOperands {
		satisfied, err := op.Satisfied(version)
		if err != nil {
			return false, fmt.Errorf("error evaluating constraint %s: %w", op, err)
		}
		if satisfied {
			return true, nil
		}
	}

	return false, nil
}

func uniqueConstraints(constraints ...Constraint) []Constraint {
	var nonNil []Constraint
	seen := make(map[string]struct{}, len(constraints))
	for _, c := range constraints {
		if c == nil {
			continue
		}
		key := constraintKey(c)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		nonNil = append(nonNil, c)
	}
	return nonNil
}

// constraintKey identifies a constraint for deduplication. The format is
// part of the identity: the same raw value in two formats (for example deb
// and rpm) carries different comparison semantics, so neither constraint
// may stand in for the other. Combined constraints key on their operands
// recursively, since Format() alone only reports the first operand's
// format. Comparison config is not part of the key: it lives on the
// Version being tested, not on the constraint, and is applied when the
// constraint is evaluated.
func constraintKey(c Constraint) string {
	if combined, ok := c.(combinedConstraint); ok {
		keys := make([]string, 0, len(combined.OrOperands))
		for _, op := range combined.OrOperands {
			if op == nil {
				keys = append(keys, "nil")
				continue
			}
			keys = append(keys, constraintKey(op))
		}
		return "combined(" + strings.Join(keys, ",") + ")"
	}
	return fmt.Sprintf("%d:%q", c.Format(), c.Value())
}
