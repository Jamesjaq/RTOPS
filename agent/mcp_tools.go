package agent

import actool "github.com/Autumn-27/norma/tool"

// MCPDomainTools is the domain-tool subset exposed to an external agent
// (OpenCode) driving ARTEX through the MCP endpoint. It is the same ToolSet
// logic the planner/worker use, minus the tools that only make sense inside a
// live engine loop (kill_work, steer_work, goal_met, get_worker_output).
//
// The caller decides whether a task context is required: exploration-graph
// tools need a task-bound ToolSet, while the asset/company tools also work
// task-lessly (they degrade with a clear error otherwise). Coverage-only tools
// are dropped when the task has the coverage feature disabled.
func (t *ToolSet) MCPDomainTools() []actool.CoreTool {
	tools := []actool.CoreTool{
		// Exploration graph: read the situation, write lineage.
		t.graphOverview(), t.nodeDetail(), t.listFacts(),
		t.addIntent(), t.recordFact(), t.addFinding(),
		t.listGoals(), t.setGoals(), t.proveGoal(), t.setConstraints(),
		t.addHint(), t.expandDigest(),
		// Cross-worker process review.
		t.listWorkerTraces(), t.searchAllWorkerTraces(), t.getWorkerTrace(),
		t.listFindings(),
		// Asset graph: works with or without a task.
		t.insertAssets(), t.listAssets(), t.listCompanies(), t.addCompanyScope(),
		// Task scope / coverage denominator.
		t.addTaskScope(), t.listUntestedAssets(),
		// Access graph: what is held (loot), what it reaches (access), and paths.
		t.addLoot(), t.listLoot(), t.grantAccess(), t.listAccess(), t.attackPaths(),
	}
	return t.DropCoverageTools(tools)
}
