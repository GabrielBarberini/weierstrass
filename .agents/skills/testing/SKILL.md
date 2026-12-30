---
name: testing
description: Design application tests with explicit proof, scope, isolation, execution, and documentation boundaries
metadata:
  category: quality
  type: skill
  version: '2026-08-02'
  triggers: test, testing, unit test, component test, integration test, narrow integration, acceptance test, e2e, hermetic test, test pyramid, coverage, mock, fixture, test structure
  priority: high
  requires: ''
  enhances: kotlin-engineer, go-engineer, elixir-engineer, frontend-engineer, quality-engineer
  conflicts: ''
  owner: engineering-enablement
  domain: quality
  tier_applicability: all
  tags: testing, quality, automation, test-architecture
---

# Testing

## When to Use This Skill

**Use when:**
- Writing or reviewing application tests
- Choosing the proof, scope, and operating mode of a test
- Organizing a test suite or migrating misplaced tests
- Designing fixtures, doubles, test data, or execution lanes
- Diagnosing flaky, coupled, slow, or unclear tests

**Don't use when:**
- The task specifically concerns load, security, or consumer-driven contract workflow; compose the corresponding specialized skill
- Repository instructions define stricter compatible rules; follow the repository rules

## Start With Repository Evidence

Before writing a test:

1. Read the repository's `AGENTS.md`, contribution guide, build files, and CI configuration.
2. Inspect neighboring tests, shared fixtures, and existing test commands.
3. State the intended proof: which failure should this test diagnose?
4. Identify the production boundaries that must be real for that proof to be credible.
5. Identify actual runtime capabilities such as files, databases, processes, sockets, containers, browsers, or remote systems.
6. Choose the cheapest reliable test shape without mocking away the contract under test.
7. Reuse the repository's framework and conventions. Do not introduce a new test library without approval.

Classification follows intended proof and required boundaries. An accidental remote call, unnecessary framework startup, or leaked resource is a test defect, not a reason to silently relabel the test.

## Describe Tests on Independent Dimensions

Test labels are not a single ladder. Describe each test using the dimensions that matter:

| Dimension | Typical values | Question answered |
|---|---|---|
| Intended proof | Technical behavior, compatibility/conformance, stakeholder acceptance | What confidence should this test provide? |
| Technical scope | Unit, component/narrow integration, broad system, end-to-end | How much production software must collaborate? |
| Operating mode | Hermetic, deployed, live | Where does it run and are dependencies controlled? |
| Capabilities | Filesystem, database, container, subprocess, socket, browser | What must the runner provide? |
| Execution policy | Fast/default, extended CI, scheduled, explicitly authorized | When is it safe and useful to run? |

Examples:
- A business-facing acceptance test may technically be a hermetic component test.
- An end-to-end journey may replace third-party systems with contract-verified doubles.
- A live adapter smoke test may call one remote endpoint without being end-to-end.
- A repository test may be a narrow persistence integration test and run in the default CI lane.

When one primary directory is required, use technical scope. Record intent and capabilities with names, markers, tags, or suite configuration.

## Intended Proof

### Technical Behavior

Proves a behavior or decision for developers. It should fail for a focused, useful reason and provide enough locality to diagnose the defect.

### Compatibility or Conformance

Proves that an adapter, serializer, schema, protocol, generated artifact, consumer, or provider honors an explicit contract.

General compatibility and adapter-conformance tests belong in this skill. For consumer-driven contract publication, provider verification, broker workflows, or deployment version selection, also load the specialized `contract-testing` skill.

### Stakeholder Acceptance

Expresses an example or requirement in terms meaningful to a user, client, operator, product partner, or other stakeholder. Acceptance is an intent, not a technical size.

Acceptance tests may be:
- **Component acceptance tests**: business-facing examples against a supported application or domain port.
- **System acceptance tests**: examples against a broadly assembled application.
- **End-to-end acceptance tests**: critical journeys across the full owned path.
- **Live acceptance tests**: explicitly authorized examples against real shared or remote systems.

A supported interface may be an application-service port, HTTP API, CLI, UI, event contract, or operator control surface. A language-level `public` method is not automatically stakeholder-facing.

Automated acceptance checks complement rather than replace exploratory testing, usability testing, accessibility evaluation, and other human investigation.

## Technical Scope

### Unit Tests

A unit is a small behavioral boundary, such as a function, method, model, use case, controller decision, service decision, or cohesive cluster of collaborating objects. It is not necessarily one class or source file.

Unit tests should:
- Stay in memory and avoid boundaries whose semantics are part of the proof.
- Be fast enough for frequent local feedback.
- Be deterministic and independent of execution order.
- Control time, randomness, identifiers, environment, and process-global state when the observed behavior can depend on them.
- Focus on one coherent outcome. Several assertions are acceptable when they jointly establish that outcome.
- Assert supported outcomes rather than private implementation.

Unit-testing styles include:
- **Predominantly sociable**: exercises a small cluster of production in-memory collaborators.
- **Predominantly solitary**: isolates the subject from most behavior-bearing collaborators using doubles.
- **Mixed**: uses production collaborators where useful and doubles only at awkward or nondeterministic boundaries.

These are styles, not separate test levels or mutually exclusive categories. A production value object plus a stub clock and fake repository is a normal mixed unit test when no external boundary semantics are under test.

### Component and Narrow Integration Tests

Prove a focused collaboration or boundary without assembling the whole system. Typical forms include:
- Multiple production modules collaborating in process
- An adapter against a realistic implementation, emulator, or protocol double
- Repository behavior against real database semantics
- Framework routing, serialization, dependency injection, or plugin registration
- A checked-in schema, workflow, generated artifact, or packaged resource contract
- A subprocess, local server, socket, or operating-system boundary

Narrow integration tests should run locally when practical, require no shared environment, declare their capabilities, and provide precise failure diagnosis.

A test becomes filesystem integration when filesystem semantics, resource packaging, paths, permissions, encoding, or lifecycle are part of its proof. Loading inert fixture bytes as test input does not by itself redefine an otherwise pure behavioral test, though repositories may still declare filesystem access as an execution capability.

### Broad System Tests

Exercise a large portion of the owned application with many components assembled. They may enter through a UI, API, CLI, or service interface and may replace remote systems with controlled doubles.

Broad tests find assembly and interaction defects that focused tests may miss, but usually cost more to maintain and diagnose. Keep progressively fewer tests as breadth, runtime, and environmental variability increase.

### End-to-End Tests

Exercise a complete owned journey from a supported entry point to an externally observable terminal outcome. End-to-end describes breadth; it does not inherently mean deployed or live.

Use end-to-end tests for critical journeys whose assembly cannot be credibly proven at a narrower scope. Selection should consider financial, security, regulatory, data-integrity, frequency, historically escaped defects, and cross-component orchestration risk.

## Operating Modes

### Hermetic

A hermetic test has no undeclared or uncontrolled dependencies outside its test-owned environment. It may use local files, processes, containers, databases, or loopback networking when their versions, lifecycle, state, and cleanup are controlled.

### Deployed

Runs against a deployed instance instead of an in-process assembly. A deployed test may still be hermetic when external dependencies are controlled.

### Live

Calls one or more real remote dependencies or shared environments. Live tests require explicit authorization, unique test data, bounded effects, cleanup, observability, and disclosure of residual nondeterminism.

Every hermetic test must be repeatable and order-independent. Tests should be parallel-safe unless they declare and justify an exclusive capability. Live tests must never be hidden inside default commands.

## Test Doubles and Verification

Use these terms precisely:
- **Dummy**: fills a required parameter but is not used.
- **Fake**: working non-production implementation, often with a simplifying shortcut.
- **Stub**: supplies controlled responses.
- **Spy**: records interactions for later observation.
- **Mock**: carries interaction expectations that participate in verification.

Prefer production collaborators when they are simple, stable, and useful. Use doubles to control nondeterminism, avoid harmful effects, or focus the intended proof. Do not mock merely to make a test look more unit-like.

Observable outcomes include:
- Return values and errors
- Public state transitions
- Persisted effects
- Emitted events or messages
- Supported interactions at a boundary
- User- or operator-visible effects

Prefer state/result verification when it proves the contract without exposing implementation. Interaction verification is appropriate when the supported interaction itself is the outcome, such as emitting a command, using a cache, or honoring a protocol. Avoid pinning private call order or incidental collaborator usage.

When a meaningful boundary is replaced, ensure the suite has risk-appropriate compatibility evidence for assumptions encoded by the double. Evidence may be an adapter integration test, schema validation, conformance fixture, provider verification, or another explicitly owned contract mechanism. This is a suite-level responsibility, not one companion test per solitary test.

## Test Topology

Follow the repository's established layout. When creating or redesigning a neutral layout, prefer technical scope:

```text
tests/
├── unit/
├── integration/
│   ├── component/
│   └── system/
├── end_to_end/
└── support/
```

Within each scope, mirror the owned production domain where practical.

Rules:
- Keep only genuine unit behavior under `unit`.
- Use category-specific fixtures for databases, servers, application assembly, and other runtime resources.
- Permit shared pure builders and factories under `support` when they are safe across levels.
- Register fixture modules explicitly using the framework's supported mechanism.
- Import only fixtures required by the test.
- Scope global setup to the category that needs it.
- Separate intentional contracts from assertions over incidental source wording or layout.
- If moving files is disruptive, add markers and execution lanes first, then migrate paths without changing behavior.

## Fixtures and Lifecycle

Fixtures arrange state; they must not hide the focal behavior.

- Default mutable scenario data to per-test scope.
- Return fresh mutable values rather than sharing scenario instances.
- Keep fixture dependencies shallow, explicit, and visible at the test.
- Use builders or factories for irrelevant construction detail and controlled variation.
- Keep builders stateless or reset them deterministically.
- Broader-scoped infrastructure is acceptable when each test receives an isolated transaction, schema, namespace, tenant, or deterministic reset and parallel execution remains safe.
- Restore patches, environment variables, module registrations, clocks, and global state deterministically.
- Clean up files, ports, threads, processes, containers, and database rows on failure as well as success.

## Writing and Describing Tests

### Naming

Use language-appropriate names that communicate subject, condition, and expected behavior. Common forms include:
- `test_<subject>`
- `test_<subject>_<condition>`
- `test_<subject>_<expected_behavior>`
- `should_<expected_behavior>_when_<condition>`

Prefer behavior or capability names over method names when refactoring may rename the implementation. Avoid `test1`, `works`, and `happy_path` without a subject.

Each test function or method, and each test class when classes are used, must communicate the behavior or requirement it verifies. Use concise docstrings where supported. An expressive idiomatic name may carry the contract when additional prose would merely repeat it.

Document important preconditions, boundary choices, and expected behavior. Do not narrate implementation steps.

### Arrange, Act, Assert

Arrange the minimum preconditions, exercise the focal behavior, and assert its observable outcome. A unit test usually has one action. Workflow, protocol, retry, saga, and state-machine tests may contain multiple named actions and observations when the sequence is the contract. Given/When/Then may better express business-facing scenarios.

### Parameterization and Repetition

Use parameterization or table-driven tests when cases share the same setup shape, action, contract, and failure interpretation. Give cases meaningful IDs.

Optimize for diagnostic clarity rather than minimum line count:
- Tolerate a small amount of repeated setup when abstraction would hide meaning.
- Extract builders for irrelevant construction detail.
- Keep strategically important edge cases separate when individual failure names improve diagnosis.
- Avoid large parameter matrices and universal fixture graphs.

Repeated automated checks remain useful for regression, important invariants, inexpensive feedback, intermittent behavior, comparable benchmarks, and mandated evidence. Repetition is not sufficient exploration: vary data, sequences, environments, and human investigation when searching for unknown defects.

## Determinism and Failure Handling

- Wait for observable readiness rather than fixed sleeps.
- Bound asynchronous waits and retries.
- Use unique test-owned identifiers and isolated workspaces.
- Block accidental remote access in hermetic suites.
- Do not depend on developer-global configuration, credentials, caches, or prior output.
- Treat flakiness as a defect; do not hide it with blanket retries or permissive assertions.

If environmental instability cannot be removed immediately, quarantine the test from blocking lanes with explicit ownership, retained diagnostics, and a remediation deadline. Do not silently ignore it.

When a broad test exposes a defect, first reproduce it with the narrowest credible regression test when possible, then fix the defect. Preserve the broad test only when it provides distinct assembly or journey confidence.

## Portfolio and Execution Policy

The test pyramid is a feedback and cost heuristic, not a mandated percentage. Prefer many fast, focused checks and progressively fewer tests as scope, cost, and environmental variability increase. Architecture and risk may justify a strong component-test layer or another portfolio shape. Do not create low-value unit tests merely to satisfy a ratio.

Repositories should provide independently diagnosable commands for categories they actually own, for example:
- `test-fast`: unit and fast hermetic component tests
- `test-hermetic`: all tests whose dependencies are declared and controlled
- `test-ci`: tests required for pull requests or the default branch
- `test-live`: explicitly authorized remote tests
- Capability-specific commands for databases, containers, browsers, or platforms

Do not require empty lanes. A generic full-suite command must not invoke live or destructive dependencies without explicit opt-in.

## Metrics and Evidence

Coverage indicates exercised code, not assertion quality or requirement coverage.

- Prefer branch or decision coverage when it better reflects meaningful logic.
- Use changed-code reports diagnostically, not as a substitute for risk analysis.
- Exclude generated and vendored code explicitly.
- Set thresholds only with repository ownership and stable baselines.
- Prefer trends and ratcheting over arbitrary organization-wide percentages.
- Track coverage, suite duration, and flake rate as separate signals.
- Consider mutation testing selectively for critical pure logic.
- Retire or revise metrics when they no longer drive the intended quality goal.

Report commands and categories executed, pass/fail outcomes, tests not run, scenarios skipped, known untested risks, unavailable capabilities, and intentional live dependencies. Never claim tests passed without execution evidence.

## Examples

### Sociable Unit Test

```python
def test_calculate_total_applies_tax_to_subtotal():
    """Return the taxed total using the production order and tax behavior."""
    order = Order(subtotal=100, tax_rate=TaxRate(Decimal("0.19")))

    total = order.calculate_total()

    assert total == Decimal("119.00")
```

This is predominantly sociable because production in-memory collaborators participate in one narrow behavior.

### Solitary Unit Test

```python
def test_place_order_rejects_insufficient_inventory():
    """Reject an order when the inventory boundary reports insufficient stock."""
    inventory = StubInventory(available_quantity=2)
    service = OrderService(inventory=inventory)
    order = order_factory(quantity=3)

    result = service.place_order(order)

    assert result == InsufficientInventory(requested=3, available=2)
```

This is predominantly solitary because the inventory boundary is controlled. The suite needs separate compatibility evidence for the production adapter's assumptions.

### Narrow Persistence Integration Test

```python
def test_payment_repository_persists_and_reloads_payment(repository):
    """Preserve public payment fields across real persistence semantics."""
    payment = payment_factory(status="pending")

    saved_payment = repository.save(payment)
    reloaded = repository.get(saved_payment.id)

    assert reloaded.id == saved_payment.id
    assert reloaded.status == "pending"
```

This is a narrow integration test because it exercises one production adapter against real persistence semantics without assembling the broader application.

### Component Acceptance Test

```python
def test_operator_can_cancel_a_pending_checkout(application):
    """Allow an operator to cancel a pending checkout through the supported port."""
    checkout = application.create_pending_checkout()

    result = application.cancel_checkout(checkout.id)

    assert result.status == "cancelled"
```

This is acceptance-facing by intent and component-scoped by technical breadth.

## Completion Checklist

- The intended proof and required production boundaries are explicit.
- Technical scope, operating mode, and runtime capabilities are honestly labeled.
- Unexpected boundary access has been removed or justified.
- Names and documentation disclose the expected behavior or requirement.
- Fixtures are minimal, isolated, and cleaned up.
- Doubles have appropriate suite-level compatibility evidence.
- The test passes alone and in its owned execution lane.
- Relevant formatting, linting, type checking, and test commands pass.
- Tests not run and residual risks are reported accurately.

## Boundaries

- **Always**: Choose credible, cost-effective evidence; preserve diagnostic clarity, isolation, and truthful execution reporting.
- **Ask First**: Add a framework, change repository-wide topology, introduce live/destructive dependencies, delete tests with business intent, or establish organization-wide numeric targets.
- **Never**: Hide actual runtime boundaries, call uncontrolled remote services from hermetic suites, accept flaky tests, leak mutable state, or claim unexecuted checks passed.
