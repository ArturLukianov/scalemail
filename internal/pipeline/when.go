package pipeline

import (
	"fmt"

	"github.com/expr-lang/expr"
	"github.com/expr-lang/expr/vm"

	"scalemail/internal/core"
)

// whenEnv builds the variables a `when` expression sees. The same shape is
// used at compile time (with zero values) so that a typo in a variable name
// or a type error fails start-up instead of the first message.
func whenEnv(m *core.Message) map[string]any {
	var (
		score         int
		direction     string
		authenticated bool
		annotations   = map[string]string{}
	)
	if m != nil {
		score = m.Score
		direction = m.Direction.String()
		authenticated = m.Envelope.AuthUser != ""
		if m.Annotations != nil {
			annotations = m.Annotations
		}
	}
	return map[string]any{
		"score":         score,
		"direction":     direction,
		"authenticated": authenticated,
		"annotations":   annotations,
		"has": func(typ string) bool {
			if m == nil {
				return false
			}
			for _, a := range m.Artifacts {
				if a.Type.String() == typ {
					return true
				}
			}
			return false
		},
		"fired": func(ruleID string) bool {
			if m == nil {
				return false
			}
			for _, f := range m.Findings {
				if f.RuleID == ruleID {
					return true
				}
			}
			return false
		},
	}
}

func compileWhen(src string) (*vm.Program, error) {
	if src == "" {
		return nil, nil
	}
	prog, err := expr.Compile(src, expr.Env(whenEnv(nil)), expr.AsBool())
	if err != nil {
		return nil, fmt.Errorf("when %q: %w", src, err)
	}
	return prog, nil
}

func evalWhen(prog *vm.Program, m *core.Message) (bool, error) {
	if prog == nil {
		return true, nil
	}
	out, err := expr.Run(prog, whenEnv(m))
	if err != nil {
		return false, err
	}
	b, _ := out.(bool)
	return b, nil
}

// EvalWhen evaluates a `when` expression against a message as the engine
// would before running a plugin. For offline tools (the lab's static
// runner) that ask whether a stage they leave out would have run.
func EvalWhen(src string, m *core.Message) (bool, error) {
	prog, err := compileWhen(src)
	if err != nil {
		return false, err
	}
	return evalWhen(prog, m)
}
