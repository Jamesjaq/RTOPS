// Package planner searches an attack state for the cheapest sequence of
// techniques that reaches an objective.
//
// The state is a set of opaque capability predicates ("access", "admin",
// "credential", "vuln:adcs", ...). A technique is a STRIPS-style action with
// preconditions and effects, a cost and a noise estimate. The search is
// uniform-cost (Dijkstra) over states with a visited set, bounded by
// expansions, depth and cost, so a dense domain can never run away.
//
// The graph is the memory and this package is the reasoning over it: callers
// project the engagement graph into predicates, run Search, and get ranked
// plans back (with counterfactual variants by simply adding a predicate).
package planner

import (
	"container/heap"
	_ "embed"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

//go:embed techniques.json
var defaultTechniques []byte

// Action is one technique instance: preconditions, effects, cost and noise.
type Action struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Requires  []string `json:"requires"`
	Grants    []string `json:"grants"`
	Cost      float64  `json:"cost"`
	Noise     int      `json:"noise"`
	Technique string   `json:"technique,omitempty"`
	Source    string   `json:"source,omitempty"`
}

// DefaultActions returns the starter technique model shipped with the planner.
func DefaultActions() ([]Action, error) {
	var actions []Action
	if err := json.Unmarshal(defaultTechniques, &actions); err != nil {
		return nil, fmt.Errorf("planner: default techniques: %w", err)
	}
	return actions, nil
}

// State is a set of predicates.
type State map[string]bool

// NewState builds a state from predicates (trimmed, lowercased, deduped).
func NewState(facts []string) State {
	s := State{}
	for _, fact := range facts {
		s.Add(fact)
	}
	return s
}

// Add inserts one predicate.
func (s State) Add(predicate string) {
	p := normalize(predicate)
	if p != "" {
		s[p] = true
	}
}

func normalize(predicate string) string {
	return strings.ToLower(strings.TrimSpace(predicate))
}

// Has reports whether the predicate is present.
func (s State) Has(predicate string) bool { return s[normalize(predicate)] }

// Satisfies reports whether every required predicate is present.
func (s State) Satisfies(required []string) bool {
	for _, req := range required {
		if !s.Has(req) {
			return false
		}
	}
	return true
}

// Clone copies the state.
func (s State) Clone() State {
	out := make(State, len(s))
	for k := range s {
		out[k] = true
	}
	return out
}

// Apply returns a new state with the granted predicates added.
func (s State) Apply(grants []string) State {
	out := s.Clone()
	for _, grant := range grants {
		out.Add(grant)
	}
	return out
}

// Facts returns the predicates sorted.
func (s State) Facts() []string {
	out := make([]string, 0, len(s))
	for k := range s {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Key is a canonical identity for the visited set.
func (s State) Key() string { return strings.Join(s.Facts(), ";") }

// Plan is one way to reach the objective.
type Plan struct {
	Actions []Action `json:"actions"`
	Cost    float64  `json:"cost"`
	Noise   int      `json:"noise"`
	Final   []string `json:"final_facts"`
}

// Result is a bounded search result.
type Result struct {
	Found      bool   `json:"found"`
	Plans      []Plan `json:"plans"`
	Expansions int    `json:"expansions"`
	Truncated  bool   `json:"truncated"`
	Reason     string `json:"reason,omitempty"`
}

// Options bound the search.
type Options struct {
	MaxPaths      int     // default 5, cap 50
	MaxExpansions int     // default 20000
	MaxDepth      int     // default 12
	MaxCost       float64 // 0 = unlimited
}

func (o *Options) normalize() {
	if o.MaxPaths <= 0 {
		o.MaxPaths = 5
	}
	if o.MaxPaths > 50 {
		o.MaxPaths = 50
	}
	if o.MaxExpansions <= 0 {
		o.MaxExpansions = 20000
	}
	if o.MaxDepth <= 0 {
		o.MaxDepth = 12
	}
}

type queueItem struct {
	state State
	plan  []Action
	cost  float64
	noise int
	index int
}

type planQueue []*queueItem

func (q planQueue) Len() int           { return len(q) }
func (q planQueue) Less(i, j int) bool { return q[i].cost < q[j].cost }
func (q planQueue) Swap(i, j int)      { q[i], q[j] = q[j], q[i]; q[i].index, q[j].index = j, i }
func (q *planQueue) Push(x any)        { item := x.(*queueItem); item.index = len(*q); *q = append(*q, item) }
func (q *planQueue) Pop() any {
	old := *q
	n := len(old)
	item := old[n-1]
	*q = old[:n-1]
	return item
}

// Search finds up to MaxPaths cheapest plans from start to a state satisfying
// goal. A goal state is recorded but not expanded further (later actions cannot
// make that path cheaper).
func Search(actions []Action, start State, goal []string, opts Options) Result {
	opts.normalize()
	res := Result{Plans: []Plan{}}
	if start == nil {
		start = State{}
	}
	if len(goal) == 0 {
		res.Reason = "goal is empty"
		return res
	}
	// Only actions that can ever contribute are kept (every required predicate
	// is either in the start state or granted by some action).
	grantable := map[string]bool{}
	for _, pred := range start.Facts() {
		grantable[pred] = true
	}
	for _, action := range actions {
		for _, grant := range action.Grants {
			grantable[normalize(grant)] = true
		}
	}
	usable := make([]Action, 0, len(actions))
	for _, action := range actions {
		ok := true
		for _, req := range action.Requires {
			if !grantable[normalize(req)] {
				ok = false
				break
			}
		}
		if ok {
			usable = append(usable, action)
		}
	}

	q := &planQueue{}
	heap.Init(q)
	heap.Push(q, &queueItem{state: start.Clone(), cost: 0})
	best := map[string]float64{start.Key(): 0}

	for q.Len() > 0 {
		item := heap.Pop(q).(*queueItem)
		if key := item.state.Key(); best[key] < item.cost {
			continue // stale entry
		}
		if item.state.Satisfies(goal) {
			res.Plans = append(res.Plans, Plan{
				Actions: item.plan, Cost: item.cost, Noise: item.noise, Final: item.state.Facts(),
			})
			if len(res.Plans) >= opts.MaxPaths {
				res.Truncated = true
				res.Reason = "max paths reached"
				break
			}
			continue
		}
		if len(item.plan) >= opts.MaxDepth {
			res.Truncated = true
			continue
		}
		if res.Expansions >= opts.MaxExpansions {
			res.Truncated = true
			res.Reason = "max expansions reached"
			break
		}
		res.Expansions++
		for _, action := range usable {
			if !item.state.Satisfies(action.Requires) {
				continue
			}
			next := item.state.Apply(action.Grants)
			key := next.Key()
			nextCost := item.cost + actionCost(action)
			if opts.MaxCost > 0 && nextCost > opts.MaxCost {
				continue
			}
			if prev, seen := best[key]; seen && prev <= nextCost {
				continue
			}
			best[key] = nextCost
			plan := make([]Action, len(item.plan)+1)
			copy(plan, item.plan)
			plan[len(item.plan)] = action
			heap.Push(q, &queueItem{state: next, plan: plan, cost: nextCost, noise: item.noise + action.Noise})
		}
	}
	res.Found = len(res.Plans) > 0
	return res
}

func actionCost(action Action) float64 {
	if action.Cost <= 0 {
		return 1
	}
	return action.Cost
}

// Sensitivity answers "which single missing predicate unlocks the most paths":
// each candidate is added to the start state and the search is re-run.
// Candidates are the preconditions of actions that are not satisfied yet.
func Sensitivity(actions []Action, start State, goal []string, opts Options, maxCandidates int) []map[string]any {
	if maxCandidates <= 0 {
		maxCandidates = 10
	}
	seen := map[string]bool{}
	candidates := []string{}
	for _, action := range actions {
		for _, req := range action.Requires {
			req = normalize(req)
			if start.Has(req) || seen[req] {
				continue
			}
			seen[req] = true
			candidates = append(candidates, req)
		}
	}
	sort.Strings(candidates)
	if len(candidates) > maxCandidates {
		candidates = candidates[:maxCandidates]
	}
	out := make([]map[string]any, 0, len(candidates))
	for _, candidate := range candidates {
		extended := start.Clone()
		extended.Add(candidate)
		res := Search(actions, extended, goal, opts)
		cost := 0.0
		if res.Found {
			cost = res.Plans[0].Cost
		}
		out = append(out, map[string]any{
			"predicate": candidate, "found": res.Found,
			"plans": len(res.Plans), "best_cost": cost,
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		fi, fj := out[i]["found"].(bool), out[j]["found"].(bool)
		if fi != fj {
			return fi
		}
		return out[i]["best_cost"].(float64) < out[j]["best_cost"].(float64)
	})
	return out
}
