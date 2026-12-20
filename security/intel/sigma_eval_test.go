package intel

import "testing"

func event() map[string]any {
	return map[string]any{
		"EventID":     4688,
		"Image":       `C:\Windows\System32\powershell.exe`,
		"CommandLine": "powershell -nop -enc SQBFAFgA",
		"User":        map[string]any{"Name": "jdoe", "Domain": "CORP"},
		"Tags":        []any{"suspicious", "encoded"},
	}
}

func TestMatchSigmaFieldSelections(t *testing.T) {
	cases := []struct {
		name      string
		detection map[string]any
		want      bool
	}{
		{"equality is case-insensitive", map[string]any{"condition": "sel", "sel": map[string]any{"User.Name": "JDOE"}}, true},
		{"nested path", map[string]any{"condition": "sel", "sel": map[string]any{"User.Domain": "corp"}}, true},
		{"list is OR", map[string]any{"condition": "sel", "sel": map[string]any{"EventID": []any{1, 4688}}}, true},
		{"contains", map[string]any{"condition": "sel", "sel": map[string]any{"CommandLine|contains": "-enc"}}, true},
		{"startswith", map[string]any{"condition": "sel", "sel": map[string]any{"Image|startswith": `c:\windows`}}, true},
		{"endswith", map[string]any{"condition": "sel", "sel": map[string]any{"Image|endswith": "powershell.exe"}}, true},
		{"regex", map[string]any{"condition": "sel", "sel": map[string]any{"CommandLine|re": `-e[nm]c`}}, true},
		{"all modifier", map[string]any{"condition": "sel", "sel": map[string]any{"Tags|contains|all": []any{"suspicious", "encoded"}}}, true},
		{"all modifier fails on one", map[string]any{"condition": "sel", "sel": map[string]any{"Tags|contains|all": []any{"suspicious", "missing"}}}, false},
		{"absent field", map[string]any{"condition": "sel", "sel": map[string]any{"ParentImage": "x"}}, false},
		{"null matches absent", map[string]any{"condition": "sel", "sel": map[string]any{"ParentImage": nil}}, true},
		{"keyword list", map[string]any{"condition": "sel", "sel": []any{"ENCODED", "benign"}}, true},
		{"map ANDs its fields", map[string]any{"condition": "sel", "sel": map[string]any{"EventID": 1, "Image": "powershell"}}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := MatchSigma(tc.detection, event())
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestMatchSigmaConditions(t *testing.T) {
	det := func(cond string) map[string]any {
		return map[string]any{
			"condition": cond,
			"selection": map[string]any{"Image|endswith": "powershell.exe"},
			"filter":    map[string]any{"User.Name": "SYSTEM"},
			"other":     map[string]any{"EventID": 1},
		}
	}
	cases := []struct {
		cond string
		want bool
	}{
		{"selection", true},
		{"selection and not filter", true},
		{"selection and filter", false},
		{"other or selection", true},
		{"other and selection", false},
		{"(other or selection) and not filter", true},
		{"1 of selection*", true},
		{"2 of selection*", false},
		{"any of them", true},
		{"all of them", false},
	}
	for _, tc := range cases {
		t.Run(tc.cond, func(t *testing.T) {
			got, err := MatchSigma(det(tc.cond), event())
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestMatchSigmaErrors(t *testing.T) {
	for _, det := range []map[string]any{
		{},
		{"condition": ""},
		{"condition": "nope"},
		{"condition": "selection and"},
		{"condition": "(selection"},
	} {
		if _, err := MatchSigma(det, event()); err == nil {
			t.Fatalf("%v: expected an error", det)
		}
	}
	// A well-formed rule that simply does not match is not an error.
	if got, err := MatchSigma(map[string]any{"condition": "selection", "selection": map[string]any{"A": "b"}}, event()); err != nil || got {
		t.Fatalf("got (%v, %v), want (false, nil)", got, err)
	}
	// An unsupported modifier must be reported, not ignored.
	if _, err := MatchSigma(map[string]any{"condition": "sel", "sel": map[string]any{"CommandLine|base64offset|contains": "x"}}, event()); err == nil {
		t.Fatal("unsupported modifier should be an error")
	}
}
