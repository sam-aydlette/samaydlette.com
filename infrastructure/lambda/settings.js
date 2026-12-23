'use strict';

// =============================================================================
// SECURITY SETTINGS EXPORT (SCG-ENH-EXP)
// =============================================================================
// The live value of every setting the Secure Configuration Guide says the
// runtime emitter reads: for each setting whose `expected.source` is
// "runtime", the facts its `assert` and `when` name, for every inventory
// component its `select` picks, taken from the statuses this run already read
// (status.js). Nothing is re-read and nothing is judged here; the comparison
// with the guide is scripts/compare-scg.py.
//
// Only named facts are exported, never a whole status object, so nothing a
// reader happens to collect (tags, names) is published by accident. A fact the
// reader could not read is listed in the component's read_errors, never
// published as a value.
//
// Kept free of AWS-SDK imports, like status.js, so the tests run it under plain
// node.
// =============================================================================

const crypto = require('crypto');

const EXPORT_VERSION = '1.0.0';

function selects(select, component) {
    if (!select || component.type !== select.type) return false;
    if (!select.attribute) return true;
    return (select.in || []).includes(component.attributes?.[select.attribute]);
}

// The facts a setting compares: each assert's fact, an eq_fact's other fact,
// the `when` fact, and the facts `report` publishes without comparing them.
function factNames(expected) {
    const names = new Set(expected.report || []);
    for (const a of [...(expected.assert || []), ...(expected.when ? [expected.when] : [])]) {
        names.add(a.fact);
        if (a.op === 'eq_fact') names.add(a.value);
    }
    return [...names].sort();
}

function buildSettingsExport(guide, statuses, deploySignal, now = new Date()) {
    const settings = [];
    for (const s of guide.settings || []) {
        const e = s.expected || {};
        if (e.source !== 'runtime') continue;
        const names = factNames(e);
        const components = statuses
            .filter(({ component }) => selects(e.select, component))
            .map(({ component, input }) => {
                const facts = {};
                for (const n of names) {
                    if (input[n] !== undefined) facts[n] = input[n];
                }
                return {
                    component_id: component.component_id,
                    facts,
                    read_errors: [...(input.read_errors || [])].sort(),
                };
            })
            .sort((a, b) => a.component_id.localeCompare(b.component_id));
        settings.push({ id: s.id, facts: names, components });
    }
    return {
        export_type: 'security-settings',
        export_version: EXPORT_VERSION,
        signal_id: crypto.randomUUID(),
        emitted_at: now.toISOString().replace(/\.\d{3}Z$/, 'Z'),
        ...(deploySignal.fedramp_id ? { fedramp_id: deploySignal.fedramp_id } : {}),
        deploy_signal_id: deploySignal.signal_id || null,
        guide_version: guide.version || null,
        settings,
        provenance: {
            builder: {
                id: 'aws-lambda://runtime-ksi-emitter',
                run_id: process.env.AWS_LAMBDA_LOG_STREAM_NAME || 'unknown',
            },
            source: { commit: deploySignal.provenance?.source?.commit || '0000000' },
        },
    };
}

module.exports = { buildSettingsExport, factNames, selects };
