package planner

// Learned path ranking: the deterministic ranker (chain severity) always
// works; this adds a model that is trained from recorded plan outcomes and
// only activates once there is enough data. The model is a logistic
// regression over a fixed feature vocabulary - honest about being linear, and
// replaceable by a graph model later behind the same Score interface.

import (
	"errors"
	"fmt"
	"math"
	"sort"
)

// MinTrainingSamples is the gate: below it, training refuses instead of
// producing a decorative model.
const MinTrainingSamples = 20

// ErrInsufficientData is returned by the gated trainer.
var ErrInsufficientData = errors.New("insufficient path outcome data")

// featureNames is the fixed vocabulary (every feature is always present).
var featureNames = []string{
	"actions", "cost", "noise", "avg_cost", "noise_per_action",
	"admin_grants", "credential_grants", "pivot_grants",
}

// PlanFeatures extracts the feature vector of one plan.
func PlanFeatures(plan Plan) map[string]float64 {
	admin, credential, pivot := 0.0, 0.0, 0.0
	for _, action := range plan.Actions {
		for _, grant := range action.Grants {
			switch grant {
			case "admin", "domain_admin":
				admin++
			case "credential":
				credential++
			case "internal_network":
				pivot++
			}
		}
	}
	n := float64(len(plan.Actions))
	features := map[string]float64{
		"actions":           n,
		"cost":              plan.Cost,
		"noise":             float64(plan.Noise),
		"admin_grants":      admin,
		"credential_grants": credential,
		"pivot_grants":      pivot,
	}
	if n > 0 {
		features["avg_cost"] = plan.Cost / n
		features["noise_per_action"] = float64(plan.Noise) / n
	}
	return features
}

// Sample is one labelled plan outcome.
type Sample struct {
	Features map[string]float64 `json:"features"`
	Success  bool               `json:"success"`
}

// LinearModel is a trained logistic regression.
type LinearModel struct {
	Weights   map[string]float64 `json:"weights"`
	Bias      float64            `json:"bias"`
	Samples   int                `json:"samples"`
	TrainedAt string             `json:"trained_at,omitempty"`
}

// Score returns the probability that a plan with these features succeeds.
func (m *LinearModel) Score(features map[string]float64) float64 {
	z := m.Bias
	for _, name := range featureNames {
		z += m.Weights[name] * features[name]
	}
	return 1 / (1 + math.Exp(-z))
}

// TrainModel fits the weights with full-batch gradient descent and L2
// regularization. Deterministic: the same samples give the same model.
func TrainModel(samples []Sample) (*LinearModel, error) {
	if len(samples) == 0 {
		return nil, fmt.Errorf("%w (0 samples)", ErrInsufficientData)
	}
	model := &LinearModel{Weights: map[string]float64{}, Samples: len(samples)}
	const epochs, lr, l2 = 600, 0.5, 0.01
	for epoch := 0; epoch < epochs; epoch++ {
		grad := map[string]float64{}
		biasGrad := 0.0
		for _, sample := range samples {
			p := model.Score(sample.Features)
			y := 0.0
			if sample.Success {
				y = 1
			}
			delta := p - y
			biasGrad += delta
			for _, name := range featureNames {
				grad[name] += delta * sample.Features[name]
			}
		}
		n := float64(len(samples))
		model.Bias -= lr * biasGrad / n
		for _, name := range featureNames {
			model.Weights[name] -= lr * (grad[name]/n + l2*model.Weights[name])
		}
	}
	return model, nil
}

// TrainModelGated refuses to train below MinTrainingSamples.
func TrainModelGated(samples []Sample) (*LinearModel, error) {
	if len(samples) < MinTrainingSamples {
		return nil, fmt.Errorf("%w: %d of %d samples", ErrInsufficientData, len(samples), MinTrainingSamples)
	}
	return TrainModel(samples)
}

// RankPlans orders plans by the model's success probability (ties keep the
// input order). It returns the scores alongside.
func (m *LinearModel) RankPlans(plans []Plan) ([]Plan, []float64) {
	type scored struct {
		plan  Plan
		score float64
		index int
	}
	items := make([]scored, len(plans))
	for i, plan := range plans {
		items[i] = scored{plan: plan, score: m.Score(PlanFeatures(plan)), index: i}
	}
	sort.SliceStable(items, func(i, j int) bool { return items[i].score > items[j].score })
	out := make([]Plan, len(plans))
	scores := make([]float64, len(plans))
	for i, item := range items {
		out[i], scores[i] = item.plan, item.score
	}
	return out, scores
}
