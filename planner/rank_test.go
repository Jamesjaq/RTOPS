package planner

import (
	"errors"
	"testing"
)

func TestPlanFeatures(t *testing.T) {
	plan := Plan{
		Actions: []Action{
			{ID: "a", Grants: []string{"access"}, Cost: 1, Noise: 2},
			{ID: "b", Grants: []string{"admin", "credential"}, Cost: 2, Noise: 1},
		},
		Cost:  3,
		Noise: 3,
	}
	f := PlanFeatures(plan)
	if f["actions"] != 2 || f["cost"] != 3 || f["noise"] != 3 {
		t.Fatalf("features = %v", f)
	}
	if f["avg_cost"] != 1.5 || f["noise_per_action"] != 1.5 {
		t.Fatalf("derived features = %v", f)
	}
	if f["admin_grants"] != 1 || f["credential_grants"] != 1 || f["pivot_grants"] != 0 {
		t.Fatalf("grant features = %v", f)
	}
}

// syntheticSamples builds separable data (cheap plans succeed) for the model.
func syntheticSamples(n int) []Sample {
	out := make([]Sample, 0, n)
	for i := 0; i < n; i++ {
		cheap := i%2 == 0
		cost := 8.0
		if cheap {
			cost = 1
		}
		out = append(out, Sample{
			Features: map[string]float64{"actions": 1, "cost": cost, "noise": 1, "avg_cost": cost},
			Success:  cheap,
		})
	}
	return out
}

func TestTrainModelLearns(t *testing.T) {
	model, err := TrainModelGated(syntheticSamples(40))
	if err != nil {
		t.Fatal(err)
	}
	cheap := model.Score(map[string]float64{"actions": 1, "cost": 1})
	expensive := model.Score(map[string]float64{"actions": 1, "cost": 8})
	if cheap <= expensive {
		t.Fatalf("model did not learn: cheap=%v expensive=%v", cheap, expensive)
	}
	if cheap < 0.6 {
		t.Fatalf("cheap plan score = %v, want > 0.6", cheap)
	}
}

func TestTrainModelGate(t *testing.T) {
	_, err := TrainModelGated(syntheticSamples(MinTrainingSamples - 1))
	if !errors.Is(err, ErrInsufficientData) {
		t.Fatalf("err = %v, want ErrInsufficientData", err)
	}
	if _, err := TrainModelGated(syntheticSamples(MinTrainingSamples)); err != nil {
		t.Fatalf("at the threshold: %v", err)
	}
}

func TestTrainModelDeterministic(t *testing.T) {
	a, err := TrainModel(syntheticSamples(40))
	if err != nil {
		t.Fatal(err)
	}
	b, err := TrainModel(syntheticSamples(40))
	if err != nil {
		t.Fatal(err)
	}
	for name, weight := range a.Weights {
		if b.Weights[name] != weight {
			t.Fatalf("weights differ for %s: %v vs %v", name, weight, b.Weights[name])
		}
	}
}

func TestRankPlans(t *testing.T) {
	model := &LinearModel{Weights: map[string]float64{"cost": -1}, Bias: 3}
	plans := []Plan{
		{Actions: []Action{{ID: "expensive"}}, Cost: 9},
		{Actions: []Action{{ID: "cheap"}}, Cost: 1},
	}
	ranked, scores := model.RankPlans(plans)
	if ranked[0].Actions[0].ID != "cheap" {
		t.Fatalf("ranking = %v (scores %v)", ranked, scores)
	}
	if scores[0] <= scores[1] {
		t.Fatalf("scores = %v", scores)
	}
}
