package planner

import "testing"

func act(id string, requires, grants []string, cost float64) Action {
	return Action{ID: id, Name: id, Requires: requires, Grants: grants, Cost: cost}
}

func TestDefaultActions(t *testing.T) {
	actions, err := DefaultActions()
	if err != nil {
		t.Fatal(err)
	}
	if len(actions) < 10 {
		t.Fatalf("technique model has %d actions", len(actions))
	}
	ids := map[string]bool{}
	for _, action := range actions {
		if action.ID == "" || action.Name == "" || len(action.Grants) == 0 {
			t.Fatalf("incomplete action: %+v", action)
		}
		if ids[action.ID] {
			t.Fatalf("duplicate action id %q", action.ID)
		}
		ids[action.ID] = true
	}
}

func TestStateBasics(t *testing.T) {
	s := NewState([]string{"Access", " cred ", ""})
	if !s.Has("access") || !s.Has("CRED") {
		t.Fatalf("state = %v", s.Facts())
	}
	next := s.Apply([]string{"admin"})
	if !next.Has("admin") || s.Has("admin") {
		t.Fatal("Apply must not mutate the original state")
	}
	if s.Key() != "access;cred" {
		t.Fatalf("key = %q", s.Key())
	}
}

func TestSearchFindsCheapestChain(t *testing.T) {
	actions := []Action{
		act("expensive", []string{"a"}, []string{"goal"}, 5),
		act("step1", []string{"a"}, []string{"b"}, 1),
		act("step2", []string{"b"}, []string{"goal"}, 1),
	}
	res := Search(actions, NewState([]string{"a"}), []string{"goal"}, Options{})
	if !res.Found || len(res.Plans) == 0 {
		t.Fatalf("no plan: %+v", res)
	}
	first := res.Plans[0]
	if first.Cost != 2 || len(first.Actions) != 2 || first.Actions[0].ID != "step1" {
		t.Fatalf("cheapest plan = %+v", first)
	}
}

func TestSearchNoPath(t *testing.T) {
	actions := []Action{act("one", []string{"a"}, []string{"b"}, 1)}
	res := Search(actions, NewState([]string{"a"}), []string{"z"}, Options{})
	if res.Found || len(res.Plans) != 0 {
		t.Fatalf("unexpected plan: %+v", res)
	}
}

func TestSearchMissingPrecondition(t *testing.T) {
	actions := []Action{act("needs", []string{"never"}, []string{"goal"}, 1)}
	res := Search(actions, NewState(nil), []string{"goal"}, Options{})
	if res.Found {
		t.Fatalf("plan without preconditions: %+v", res)
	}
}

func TestSearchDepthLimit(t *testing.T) {
	actions := []Action{
		act("1", []string{"a"}, []string{"b"}, 1),
		act("2", []string{"b"}, []string{"c"}, 1),
		act("3", []string{"c"}, []string{"goal"}, 1),
	}
	res := Search(actions, NewState([]string{"a"}), []string{"goal"}, Options{MaxDepth: 2})
	if res.Found || !res.Truncated {
		t.Fatalf("depth limit not enforced: %+v", res)
	}
}

func TestSearchStartSatisfiesGoal(t *testing.T) {
	res := Search(nil, NewState([]string{"done"}), []string{"done"}, Options{})
	if !res.Found || len(res.Plans) != 1 || len(res.Plans[0].Actions) != 0 {
		t.Fatalf("empty plan expected: %+v", res)
	}
}

func TestSensitivityRanksByBestCost(t *testing.T) {
	actions := []Action{
		act("creds", []string{"cred"}, []string{"access"}, 1),
		act("own", []string{"access"}, []string{"goal"}, 1),
	}
	res := Sensitivity(actions, NewState(nil), []string{"goal"}, Options{}, 5)
	if len(res) != 2 {
		t.Fatalf("candidates = %+v", res)
	}
	// Adding "access" is one step from the goal; adding "cred" needs two.
	if res[0]["predicate"] != "access" || res[0]["best_cost"] != float64(1) {
		t.Fatalf("top candidate = %+v", res[0])
	}
	if res[1]["predicate"] != "cred" || res[1]["found"] != true || res[1]["best_cost"] != float64(2) {
		t.Fatalf("second candidate = %+v", res[1])
	}

	// A candidate that does not unlock anything alone is reported as not found.
	combo := []Action{act("combo", []string{"a", "b"}, []string{"goal"}, 1)}
	res = Sensitivity(combo, NewState(nil), []string{"goal"}, Options{}, 5)
	if len(res) != 2 || res[0]["found"] != false || res[1]["found"] != false {
		t.Fatalf("combo sensitivity = %+v", res)
	}
}
