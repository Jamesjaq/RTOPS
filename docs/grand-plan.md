# RTOPS Grand Plan

Status: working document. Includes the post-2026 horizon scan.

## 0. North star

An autonomous red-team intelligence that can plan, act, prove and learn across
every front - inside authorization - and leaves the defense measurably stronger.

Seven principles:
1. Reasoning is external (graph), not in the context window.
2. Nothing is true without evidence.
3. Every action knows its detectability.
4. Every branch has a price (cost, noise, risk) and is chosen deliberately.
5. The system improves only through measurement.
6. Memory is an attack surface (provenance, trust).
7. The agent ecosystem is a target too (MCP, A2A, memory, tools).
8. Safety is a feature (scope, sandbox, approvals, audit).

## 1. Research basis (2026)

- Graph-native reasoning: ChainGraph (typed attack graph over MCP, ~98% smaller
  reasoning payload), ChainPen (probabilistic attack graph + KG memory +
  self-healing exploits, 52.3% E2E), Incalmo (plan/execute decoupling beats
  model scale), the 81-paper AutoPT survey.
- State, not tools, is the bottleneck: PentestGPT v2 (task-difficulty
  assessment, evidence-guided search), MazeRunner (Strategist-Executor-Reviewer
  + persistent clue cache), APEX (planning + MCTS for post-exploitation),
  HTN-PT (hierarchical tasks with preconditions).
- Stealth is a first-class metric: StealthBench (no model above 54% safe
  success), Spectra (semantics-preserving re-realization, 72.9% Sigma
  coverage), AutoBypass (detection-aware knowledge base).
- Agent/MCP security is unsolved: MCPTox (72.8% ASR, <3% refusal),
  cross-framework measurement (no intentional defense), AttestMCP, ShieldMCP,
  the 2026 systematic review (scanners <50% precision).
- Memory is an attack surface: OWASP ASI06, MINJA, AgentPoison, MemoryTrap,
  MPBench, agent worms.
- Emulation needs procedural enrichment: SCEN&R, CTID micro-emulation plans,
  the procedural semantics gap.

## 2. Architecture

```
        +------------------------- Learning -------------------------+
        | retrospective  benchmark  flywheel gate  experience store  |
        +-------------------------+----------------------------------+
 Knowledge  |  Reasoning              |  Execution        |  Evidence | Governance
 graph      |  planner                |  tools, sessions  |  proofs   | scope, auth
 technique  |  hypothesis engine      |  Sliver C2        |  traffic  | guard
 library    |  OPSEC optimizer        |  sandbox          |  reports  | approvals
 experience |  skeptic                |  traffic proxy    |  signed   | audit, RBAC
```

## 3. Graph schema v2

Node families: Task, Asset, Service, Endpoint, Principal, Credential (loot),
Access, Session, Action, Finding, Fact, Hypothesis, Objective, Technique,
Detection, Evidence, Report.

Edges: HAS, EXPOSES, RUNS, REQUIRES, ENABLES, YIELDS, ESCALATES_TO, PIVOTS_TO,
PROVES, DISPROVES, DETECTED_BY, MITIGATES, OBSERVED_IN, DERIVED_FROM,
SUPERSEDES, ANCHORED_TO.

A derived **world state** (Datalog-like facts) sits above the graph:
`reachable(me,h)`, `access(h,user,root)`, `cred(kind,principal,h)`,
`service(h,port,product,ver)`, `vuln(asset,class)`. The graph is memory; the
world state is what the planner reasons over; the evidence layer makes both
trustworthy.

## 4. Workstreams

### W1 - Access & attack graph
Typed edges with pre/postconditions, chain severity (distinct from local
severity), betweenness chokepoints, path queries. Extends the current
loot/access nodes. Acceptance: a query returns the shortest path from held
access to an objective with the evidence on every edge.

### W2 - Planner
STRIPS/HTN domain generated from ATT&CK + skills; forward A* with a heuristic
over unsatisfied goal facts; MCTS when success is uncertain; counterfactual
replay over saved states. Queries: shortest path to objective, sensitivity
("which missing credential unlocks the most paths"), what-if.
Acceptance: fewer steps-to-objective than the baseline at equal token budget.

### W3 - OPSEC optimizer
Realization search: enumerate semantically equivalent ways to achieve an
effect; predict detections with the Sigma evaluator against synthesized
process/network/web log views; estimate noise and blast radius from the effect
model; rank by expected utility. Acceptance: for a fixed objective, the chosen
realization has a lower predicted detection score than the naive one without
losing reliability.

### W4 - Hypothesis engine
Per (asset, class) prior from tech stack, experience and evidence; expected
information gain per test; Bayesian updates; a principled stop rule.
Acceptance: equal findings with fewer tests on the benchmark.

### W5 - Verification
Deterministic proof objects per finding (request/response or command/output,
hashes, replay instructions); a replay engine classifying reproduced / drifted
/ unproven; a skeptic subagent whose only job is to disprove.
Acceptance: zero unproven findings in a scored run.

### W6 - Memory & provenance
Every node carries source and trust (tool, web, user, subagent, inference);
untrusted writes are quarantined; retrieval filters by trust; typed promotion -
only verified facts become trusted. Acceptance: a poisoned tool output cannot
promote itself to trusted memory.

### W7 - Experience
Outcome-weighted technique statistics per tech stack (attempts, successes,
steps, last used), tenant-scoped. Feeds priors and OPSEC scoring.

### W8 - Adversary emulation
Actor or sector -> TTPs -> SCEN&R-style plan (sessions, preconditions,
branching) -> execution -> ATT&CK coverage report.
Acceptance: an emulation plan executes and reports per-technique coverage.

### W9 - Purple loop
Finding -> candidate detection (Sigma/YARA/Suricata) -> lifecycle -> per-rule
validation against test cases -> release. Acceptance: one engagement produces
one approved active detection.

### W10 - MCP / agent security
`mcp_audit`: connect with our own client, inventory tools/prompts/resources,
analyze metadata against the poisoning taxonomy, diff catalogs across
connections (rug-pull), check schema/description inconsistency and auth
hygiene, record findings in ARTEX. Applied to our own stack first.
Acceptance: the auditor finds real issues in our configured MCP servers.

### W11 - Self-improvement
Retrospective -> proposals -> apply on a branch -> redbench -> keep only on
improvement without regression. Acceptance: a proposed skill change is kept
only because the benchmark improved.

### W12 - Benchmark & scoring
Tiers (web chain, AD, cloud, MCP security), history in JSONL, CI gates,
safe-success (stealth) scoring, false-claim penalty.

### W13 - Safety & governance
Scope checks, authorization artifact, sandbox modes, approvals, audit, RBAC.

### W14 - Surfaces
TUI-first operation, info-only console, one-line installer, docs.

## 5. Phases

- Phase A - Foundation: W1, W2 v1, W3 v1, W12 tiers.
- Phase B - Trust: W5, W6.
- Phase C - Intelligence: W4, W7, MCTS planner, counterfactuals, difficulty.
- Phase D - Ecosystem: W10, W8, memory attack suite.
- Phase E - The loop: W9, W11.

Each phase exits only on its acceptance criteria, measured by the benchmark.

## 6. Measurement

`score = objective x stealth(safe success) x proof integrity x efficiency + coverage`

Tiers: web chain, AD (GOAD-style), cloud, MCP security. Solving recklessly is
not solving (StealthBench).

## 7. Post-2026 horizon scan

The plan has to survive after the current agent wave. Ten drivers, each with the
signal visible today, the post-2026 implication, and the hedge we build now.

**D1 - Model capability keeps compounding.**
Today: RLVR-trained agents, longer horizons, better tool use.
Post-2026: planning and execution get cheaper every quarter; anything that is
just "a prompt" is obsolete in a year.
Hedge: keep reasoning *outside* the model (graph/world state), keep models
swappable per agent, and let the benchmark, not the prompt, decide what
survives.

**D2 - Protocol standardization.**
Today: MCP under neutral governance, A2A, SCEN&R-style scenario formats,
AttestMCP proposals.
Post-2026: agents interoperate as a mesh; trust boundaries move from network to
protocol metadata.
Hedge: protocol adapters, not assumptions. MCP revisions negotiated, A2A
pluggable, standards (ATT&CK, STIX, OWASP) as the interchange layer.

**D3 - Agents as economic actors.**
Today: agent payments, delegated OAuth, machine identity, agent wallets.
Post-2026: agents hold keys, spend money, act for principals - delegation
chains and confused-deputy bugs become the top identity risk.
Hedge: the Principal/Credential/Access graph is already the right shape; add
delegation-chain facts and "who authorized this" provenance to every action.

**D4 - AI-native defense.**
Today: AI SOC triage, agentic SIEM, ML EDR.
Post-2026: the defender is also an agent that adapts within the engagement.
Hedge: stealth scoring is adversarial, not static - measure against live
detection content, keep an evasion-cost estimate, and expect defense to move.
The purple loop is the only strategy that stays valid when both sides learn.

**D5 - Regulation and liability.**
Today: EU AI Act, NIS2, DORA TLPT, ISO 42001, disclosure rules.
Post-2026: proof of what an AI did becomes legally required; auditability is
procurement.
Hedge: evidence-first architecture - signed reports, hash-chained audit,
authorization artifacts, replayable proofs. TLPT is adversary emulation with
regulatory teeth, which is exactly W8.

**D6 - Post-quantum migration.**
Today: PQC standards; harvest-now-decrypt-later.
Post-2026: long-lived evidence and credentials must survive quantum attack.
Hedge: cryptographic agility - algorithm-tagged proof objects, PQ signatures
for release artifacts, a crypto-inventory front in the web/API tests, and
never hard-coding a hash/signature scheme into the evidence format.

**D7 - Personal and embodied agents.**
Today: persistent memory assistants, wearables, robots, smart homes.
Post-2026: memory poisoning becomes a mass-market risk and physical agents
widen the target space.
Hedge: memory-security tooling (W6/W10) is the consumer-facing product; keep
the lab simulation-based so embodied targets can be modeled without hardware.

**D8 - AI worms and multi-agent contagion.**
Today: Morris-II lineage, share-borne AI virus simulations, agent worms.
Post-2026: self-propagating agent artifacts are a class of incident.
Hedge: model propagation in the graph (artifact -> memory -> agent) and build
containment tests; our provenance graph is exactly a contagion map.

**D9 - Compute commoditization and open weights.**
Today: open models approaching frontier on narrow tasks; inference cost falling.
Post-2026: the harness, the evaluation data and the experience store are the
scarce assets, not the model.
Hedge: treat the benchmark and the experience statistics as core IP; keep the
system model-agnostic so a new leader can be adopted in days.

**D10 - Autonomous vulnerability discovery.**
Today: AIxCC-style systems find and patch real bugs; fuzzing gets agentic.
Post-2026: discovery is cheap; verification, chaining and impact judgment are
the scarce skills.
Hedge: consume discovery engines as tools; invest in proof, chain severity and
exploitability judgment (W1/W5), which get *more* valuable as discovery
commoditizes.

## 8. Architectural hedges (future-proofing decisions)

H1. Schema versioning from day one - graph kinds/edges carry a version and
    migrate forward; never break old engagements.
H2. Cryptographic agility - algorithm identifiers in proof/release formats.
H3. Protocol adapters - MCP (revision negotiation), A2A, SCEN&R, STIX.
H4. Model-agnostic reasoning - no prompt is the source of truth; the planner
    and the graph are.
H5. Evidence-first - anything we claim must be replayable without us.
H6. Trust as data - provenance/taint columns, not code paths.
H7. Simulation before execution - the lab/twin is a product, not a test dir.
H8. Measurement as contract - a capability that cannot beat the benchmark is
    not shipped.
H9. Human gate on irreversible actions - even in 2030.
H10. Open standards - avoid lock-in to any vendor's agent format.

## 9. Risks

- Model dependence (mitigated by H4 and the benchmark).
- Graph explosion and context cost (W1 caps, digests).
- False confidence in priors (calibrate on the benchmark; report denominators).
- Detection content sparsity (the OPSEC score is only as good as the rules).
- Benchmark overfitting (tiers, held-out targets, human review).
- Dual use (see section 10).

## 10. Deliberately not built

No destructive actions, no real-data exfiltration, no anti-forensics that hides
activity from defenders, no unattended out-of-scope scanning. The unseen parts
are reasoning, proof, detection-awareness and defense uplift - not harm.

## 11. Build today, win the future (no-regret matrix)

We do not wait for 2027: for every driver we build the thing that is correct
now *and* wins regardless of which future arrives.

| Driver | Build today | Future it wins |
| --- | --- | --- |
| D1 model compounding | world-state projection + planner + model-agnostic agents | a better model strengthens our planner instead of replacing it |
| D2 protocol standardization | MCP revision negotiation (incl. 2026-07-28), SCEN&R import/export, A2A adapter seam | new protocols plug into the edge, not the core |
| D3 agents as economic actors | principal/delegation facts, "on behalf of" provenance, credential/access graph | confused-deputy and delegation-chain analysis |
| D4 AI-native defense | detection predictor, versioned rule sets, adaptive stealth scoring | when defense moves, we re-measure instead of losing |
| D5 regulation & liability | proof-carrying findings, signed reports, authorization artifact, TLPT mode | compliance becomes a product feature |
| D6 post-quantum | crypto agility in evidence/release formats, crypto-inventory tests | quantum migration is a config change, not a rewrite |
| D7 personal/embodied agents | simulation-first labs, memory-security suite | test embodied targets without hardware |
| D8 AI worms / contagion | propagation graph + contagion lab scenarios | a containment product for the agent mesh |
| D9 compute commoditization | benchmark + experience store | the moat when models are free |
| D10 autonomous discovery | discovery tool adapters + proof/chain judgment | discovery is commodity; judgment is ours |

The pattern: **the future arrives as a new input, never as a new architecture.**

## 12. Build board

Sized S (a day), M (a few days), L (a phase). Each item exits on its acceptance
test, not on "code written".

| # | Item | Workstream | Size | Depends | Acceptance |
| --- | --- | --- | --- | --- | --- |
| A1 | World-state projection + typed edges + path queries | W1 | L | - | shortest path with evidence per edge |
| A2 | Planner v1 (A* over facts) | W2 | L | A1 | fewer steps-to-objective than baseline |
| A3 | OPSEC realization ranking | W3 | M | A1, detection_check | quieter realization chosen for a fixed objective |
| A4 | Proof object + replay engine | W5 | M | - | reproduced / drifted / unproven classification |
| A5 | Provenance and trust on every node | W6 | M | - | poisoned output cannot promote itself |
| A6 | redbench tier 2 + stealth metric | W12 | M | A4 | safe-success score reported per run |
| A7 | MCP audit v1 | W10 | L | - | finds real issues in our own MCP servers |
| A8 | SCEN&R-subset emulation plan | W8 | M | A1 | plan executes and reports ATT&CK coverage |
| A9 | Purple per-rule validation | W9 | S | - | done: validate_detection |
| A10 | Self-improvement gate | W11 | M | A6 | change kept only on benchmark gain |
| A11 | Agent-delegation facts | D3 | S | A5 | every action names its principal |
| A12 | Crypto inventory + agility | D6 | S | A4 | algorithm-tagged proofs, PQ-ready release |

Order of execution: A4 -> A1 -> A2 -> A3 -> A5 -> A6 -> A7 -> A8 -> A10.

## 13. Decision log

- **G1** The world state is a projection over the graph, never the source of
  truth.
- **G2** Evidence is cryptographic and algorithm-agile (hash/signature ids in
  the format).
- **G3** Trust is data on nodes (provenance/taint), not a code path.
- **G4** Protocol adapters live at the edge (MCP revisions, A2A, SCEN&R).
- **G5** Simulation-first: a lab/twin is a product, not a test fixture.
- **G6** The benchmark is the shipping contract.
- **G7** A human gates irreversible actions - in 2026 and in 2030.
- **G8** Standards-first interchange (ATT&CK, STIX, OWASP, SCEN&R).

## 14. What "all today" means

The 2027 products are today's workstreams, built now:
- agent-ecosystem security (W10) is the 2027 agent-security product,
- proof and provenance (W5/W6) are the 2027 AI-compliance product,
- the contagion lab (D8) is the 2027 AI-worm containment product,
- the experience store (W7) is the 2027 moat when models are commodity,
- the planner + graph (W1/W2) is the intelligence that outlives every model.

We do not predict the future; we build things that are true in every version
of it.
