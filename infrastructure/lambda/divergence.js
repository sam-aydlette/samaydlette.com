// =============================================================================
// DEPLOY <-> RUNTIME DIVERGENCE
// =============================================================================
// The deploy gate evaluates a Terraform plan; this Lambda evaluates the live
// account a day later. Both run the same compiled policy, so a disagreement is
// meaningful: either the account drifted after apply, or the two enforcement
// points were fed different facts about the same resource. Until this check
// existed the disagreement was published on both sides and read by neither.
//
// The load-bearing distinction is between a resource that regressed and an
// evaluator that could not look. A `category: "input"` violation
// (resource_read_error, config_error, input_error) means this Lambda failed to
// reach a verdict — an observer fault. Counting those as regressions would
// report drift every time a permission is missing, which is exactly the
// failure this pipeline has already published for four weeks. They are
// reported separately as `unassessed`, and the overall status degrades rather
// than diverging.
//
// Callers acting on this block (alerting, gating, any future rollback) must
// key on `status === "diverged"` and on `regressions`, never on the raw
// validation results, or they inherit that conflation.
//
// Most KSIs have no rule that reads live state, so "no regression" says nothing
// about them. The block therefore says how many KSIs were checked live, of how
// many, and names the rest. A KSI is checked live when a policy rule naming it
// evaluated a live resource of one of the rule's types. That is how
// policies/compliance/ksi.rego credits a rule at the live stage, and
// tests/package/test_ksi_methods.py holds the two to the same answer. In both,
// a rule that could not judge a resource of its types did not check it, unless
// it still found a violation; the read error itself is in `unassessed`.
// These counts never change `status`.
// =============================================================================

const GATE_POLICY_ID = 'terraform.compliance';

// Same list as could_not_judge in policies/compliance/ksi.rego.
const COULD_NOT_JUDGE = ['resource_read_error', 'config_error', 'input_error'];

// The KSI-bearing rules in an `opa inspect -a --format json` document, one per
// rule ID, or null when it holds none. A plan_only rule never reads live state,
// so it is left out. Must match rule_annotations in
// scripts/package/_ksi_methods.py.
function rulesFromInspect(doc) {
    const rules = new Map();
    for (const { annotations } of doc?.annotations ?? []) {
        const custom = annotations?.custom ?? {};
        if (annotations?.scope !== 'rule' || !custom.ksi_ids?.length || custom.plan_only) continue;
        if (!rules.has(custom.id)) rules.set(custom.id, { id: custom.id, ksis: new Set(), types: new Set() });
        const rule = rules.get(custom.id);
        custom.ksi_ids.forEach((k) => rule.ksis.add(k));
        (custom.resource_types ?? []).forEach((t) => rule.types.add(t));
    }
    return rules.size > 0 ? [...rules.values()] : null;
}

// The KSIs a policy rule checked against a live resource in this run.
function checkedLive(components, validations, rules) {
    const typeOf = new Map(components.map((c) => [c.component_id, c.attributes?.tf_type]));
    const seen = validations
        .filter((v) => v.policy?.id === GATE_POLICY_ID)
        .flatMap((v) => (v.component_refs ?? []).map((ref) => ({
            type: typeOf.get(ref),
            fired: new Set((v.violations ?? []).map((x) => x.id)),
        })))
        .filter((o) => o.type);
    const judged = rules.filter((r) => {
        const mine = seen.filter((o) => r.types.has('*') || r.types.has(o.type));
        if (mine.some((o) => o.fired.has(r.id))) return true;
        return mine.length > 0 && !mine.some((o) => COULD_NOT_JUDGE.some((id) => o.fired.has(id)));
    });
    return new Set(judged.flatMap((r) => [...r.ksis]));
}

// `rules` comes from rulesFromInspect. Without it the counts are left out, so a
// reader sees that they are unknown instead of a number nobody measured.
function liveCoverage(deploySignal, validations, rules) {
    if (!rules) return {};
    const checked = checkedLive(deploySignal.components ?? [], validations, rules);
    const ids = [...new Set((deploySignal.ksis ?? []).map((k) => k.id))];
    const without = ids.filter((id) => !checked.has(id)).sort();
    return {
        ksis_compared: ids.length - without.length,
        ksis_total: ids.length,
        ksis_without_live_check: without,
    };
}

function computeDivergence(deploySignal, validations, rules = null) {
    const deployStatus = new Map((deploySignal.ksis ?? []).map((k) => [k.id, k.status]));
    const regressed = new Map();
    const unassessed = new Map();
    let unattributed = 0;

    for (const v of validations) {
        if (v.result !== 'fail') continue;
        for (const viol of v.violations ?? []) {
            const ksiIds = viol.ksi_ids ?? [];
            if (ksiIds.length === 0) {
                unattributed += 1;
                continue;
            }
            const target = viol.category === 'input' ? unassessed : regressed;
            for (const id of ksiIds) {
                if (!target.has(id)) target.set(id, new Set());
                target.get(id).add(viol.id);
            }
        }
    }

    const entries = (m, runtimeStatus, filter) =>
        [...m.entries()]
            .filter(([id]) => (filter ? filter(deployStatus.get(id)) : true))
            .map(([id, ids]) => ({
                ksi_id: id,
                deploy_status: deployStatus.get(id) ?? 'unknown',
                runtime_status: runtimeStatus,
                violation_ids: [...ids].sort(),
            }))
            .sort((a, b) => a.ksi_id.localeCompare(b.ksi_id));

    // A KSI the deploy gate published as passing or not-evaluated can regress.
    // Where both enforcement points already agree a KSI is failing there is no
    // divergence to report — the finding is simply open. A KSI the deploy
    // signal does not carry has nothing to compare against.
    const regressions = entries(regressed, 'fail', (s) => s === 'pass' || s === 'not-evaluated');
    const unassessedList = entries(unassessed, 'unassessed', null);

    let status = 'converged';
    if (regressions.length > 0) status = 'diverged';
    else if (unassessedList.length > 0 || unattributed > 0) status = 'degraded';

    return {
        status,
        compared_against: {
            signal_id: deploySignal.signal_id ?? null,
            emitted_at: deploySignal.emitted_at ?? null,
            commit: deploySignal.provenance?.source?.commit ?? null,
        },
        ...liveCoverage(deploySignal, validations, rules),
        regressions,
        unassessed: unassessedList,
        unattributed_failures: unattributed,
    };
}

module.exports = { computeDivergence, rulesFromInspect };
