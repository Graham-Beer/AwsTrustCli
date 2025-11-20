package trustpolicy

import (
	"encoding/json"
	"errors"
	"reflect"
	"sort"
)

// TrustPolicyDocument is a lightweight representation (matching earlier versions)
type TrustPolicyDocument struct {
	Version   string      `json:"Version"`
	Statement []Statement `json:"Statement"`
}

type Statement struct {
	Effect    string     `json:"Effect"`
	Action    any        `json:"Action"`
	Principal any        `json:"Principal"`
	Condition *Condition `json:"Condition,omitempty"`
}

type Condition struct {
	StringEquals map[string]any `json:"StringEquals,omitempty"`
}

// ensureCondition ensures maps exist
func ensureCondition(st *Statement) {
	if st.Condition == nil {
		st.Condition = &Condition{StringEquals: map[string]any{}}
	}
	if st.Condition.StringEquals == nil {
		st.Condition.StringEquals = map[string]any{}
	}
}

// normalize accepts nil|string|[]any and returns []string
func normalize(raw any) ([]string, error) {
	switch v := raw.(type) {
	case nil:
		return []string{}, nil
	case string:
		return []string{v}, nil
	case []any:
		out := make([]string, 0, len(v))
		for _, it := range v {
			s, ok := it.(string)
			if !ok {
				return nil, errors.New("non-string element in array")
			}
			out = append(out, s)
		}
		return out, nil
	default:
		return nil, errors.New("unsupported type for sts:ExternalId")
	}
}

// UpdateStatementWithIDs updates a single statement with multiple IDs.
// If remove==true, it removes the provided IDs; otherwise adds them idempotently.
// Returns (changed bool, report string, err)
func UpdateStatementWithIDs(st *Statement, ids []string, remove bool) (bool, string, error) {
	ensureCondition(st)
	current, err := normalize(st.Condition.StringEquals["sts:ExternalId"])
	if err != nil {
		return false, "invalid existing external ID format", err
	}

	orig := append([]string(nil), current...)
	set := map[string]struct{}{}
	for _, v := range current {
		set[v] = struct{}{}
	}

	if remove {
		// remove all listed ids
		for _, id := range ids {
			delete(set, id)
		}
	} else {
		for _, id := range ids {
			set[id] = struct{}{}
		}
	}

	// produce new slice (sorted to keep deterministic output)
	newList := make([]string, 0, len(set))
	for k := range set {
		newList = append(newList, k)
	}
	sort.Strings(newList)

	// if empty, keep as empty slice (not nil)
	st.Condition.StringEquals["sts:ExternalId"] = newList

	changed := !reflect.DeepEqual(orig, newList)
	if changed {
		if remove {
			return true, "removed specified external IDs", nil
		}
		return true, "added specified external IDs", nil
	}

	if remove {
		return false, "not found, no change", nil
	}
	return false, "already present, no change", nil
}

// Validate confirms basic JSON marshaling and presence of statements
func Validate(policy TrustPolicyDocument) error {
	if len(policy.Statement) == 0 {
		return errors.New("no statements in trust policy")
	}
	_, err := json.Marshal(policy)
	return err
}
