'use strict';

// =============================================================================
// LIVE STATUS READERS (VDR-TFR-MVX)
// =============================================================================
// One reader per inventory component type (compute and operations resources,
// KMS keys, the TLS certificate, the hosted zone's DNSSEC and the trail). Each reads the resource's live
// status through `call(service, operation, params)` and returns the
// {type, name, ...facts} object the Rego rules in
// infrastructure/policy/runtime_status.rego evaluate. Resources are discovered
// from the inventory, never named here.
//
// A call that fails is NOT evidence that a setting is off: the attributes it
// would have supplied go into `read_errors`, and gate.rego reports them as
// resource_read_error (unassessed) instead of a finding. Only the SDK error
// name is logged; the published signal never carries an error message.
//
// This module imports no AWS SDK, so it runs and is tested under plain node
// (tests/test_runtime_status_readers.py). index.js supplies the real `call`.
// =============================================================================

const crypto = require('crypto');
const { withAccount, PLACEHOLDER } = require('./account');
const { canonicalize } = require('./canonical');

// Inventory type -> the Terraform type the rules key on, when the component
// does not carry attributes.tf_type.
const TF_TYPES = {
    function: 'aws_lambda_function',
    log_group: 'aws_cloudwatch_log_group',
    metric_alarm: 'aws_cloudwatch_metric_alarm',
    event_schedule: 'aws_cloudwatch_event_rule',
    notification_topic: 'aws_sns_topic',
    message_queue: 'aws_sqs_queue',
    kv_table: 'aws_dynamodb_table',
    api_gateway: 'aws_apigatewayv2_api',
    identity_provider: 'aws_cognito_user_pool',
    kms_key: 'aws_kms_key',
    tls_certificate: 'aws_acm_certificate',
    dns_zone: 'aws_route53_zone',
    audit_log_trail: 'aws_cloudtrail',
    iam_role: 'aws_iam_role',
    iam_policy: 'aws_iam_role_policy',
    iam_user: 'aws_iam_user',
    iam_group: 'aws_iam_group',
    oidc_provider: 'aws_iam_openid_connect_provider',
    account: 'aws_account',
    access_analyzer: 'aws_accessanalyzer_analyzer',
    threat_detector: 'aws_guardduty_detector',
    security_hub: 'aws_securityhub_account',
};

const DAY_MS = 24 * 60 * 60 * 1000;

// Whole days from `from` to `to`; null when either date is missing.
function daysBetween(from, to) {
    if (!from || !to) return null;
    const ms = new Date(to).getTime() - new Date(from).getTime();
    return Number.isFinite(ms) ? Math.floor(ms / DAY_MS) : null;
}

// Functions are read first: a queue is a dead-letter queue when a function
// names it, and the queue reader needs that answer.
const ORDER = Object.keys(TF_TYPES);

function regionOf(c) {
    if (c.attributes?.region) return c.attributes.region;
    const parts = String(c.native_id || '').split(':');
    return parts[0] === 'arn' && parts[3] ? parts[3] : null;
}

function tagMap(list) {
    // [{Key, Value}] -> {Key: Value}; a map passes through.
    if (Array.isArray(list)) return Object.fromEntries(list.map((t) => [t.Key, t.Value]));
    return list && typeof list === 'object' ? list : {};
}

// The account ID redacted as scripts/_redact.py does, so a live value can be
// compared with the published inventory.
const ACCOUNT_ID = /(?<![0-9A-Za-z])[0-9]{12}(?![0-9A-Za-z])/g;
const redact = (text) => String(text).replace(ACCOUNT_ID, PLACEHOLDER);

// An IAM policy in the form two equivalent documents share. Must match
// normalized_policy in scripts/build-ksi-signal.py, which hashes the inventory's
// copy (tests/test_policy_hash_parity.py checks both on one set of documents).
const POLICY_SETS = ['Action', 'NotAction', 'Resource', 'NotResource'];

function asSorted(v) {
    const keyed = new Map((Array.isArray(v) ? v : [v]).map((i) => [canonicalize(i), i]));
    return [...keyed.keys()].sort().map((k) => keyed.get(k));
}

function mapValues(obj, fn) {
    return Object.fromEntries(Object.entries(obj).map(([k, v]) => [k, fn(v)]));
}

function normalizePolicy(doc) {
    const d = typeof doc === 'string' ? JSON.parse(doc) : doc;
    const stmts = Array.isArray(d.Statement) ? d.Statement : [d.Statement];
    const Statement = stmts.map((st) => {
        if (!st || typeof st !== 'object' || Array.isArray(st)) return st;
        const out = { ...st };
        for (const k of POLICY_SETS) if (k in out) out[k] = asSorted(out[k]);
        for (const k of ['Principal', 'NotPrincipal']) {
            if (out[k] && typeof out[k] === 'object') out[k] = mapValues(out[k], asSorted);
        }
        if (out.Condition && typeof out.Condition === 'object') {
            out.Condition = mapValues(out.Condition, (body) => mapValues(body || {}, asSorted));
        }
        return out;
    });
    return { ...d, Statement };
}

// SHA-256 over the redacted, normalized, canonically serialized policy. IAM
// returns policy documents URL-encoded.
function policySha256(encoded) {
    const doc = typeof encoded === 'string' ? JSON.parse(decodeURIComponent(encoded)) : encoded;
    return crypto.createHash('sha256').update(redact(canonicalize(normalizePolicy(doc))), 'utf8').digest('hex');
}

// Access key states that cannot sign a request. Any other state counts as active.
const UNUSABLE_KEY = ['Inactive', 'Expired'];

// The last path segment of an ARN or name, for messages that must not carry ARNs.
const shortName = (v) => String(v).split('/').pop();

// Expected vs live names: [unlisted, missing], each sorted.
function setDiff(expected, live) {
    const e = new Set(expected);
    const l = new Set(live);
    return [[...l].filter((x) => !e.has(x)).sort(), [...e].filter((x) => !l.has(x)).sort()];
}

const NO_SUCH_ENTITY = 'NoSuchEntityException';

// Run one read; on failure record the attributes it would have supplied.
async function attempt(facts, attrs, label, fn) {
    try {
        await fn();
    } catch (err) {
        facts.read_errors.push(...attrs);
        console.warn(`${label} failed: ${err.name || 'UnknownError'}`);
    }
}

const READERS = {
    async function(c, call, ctx, facts) {
        const arn = withAccount(c.native_id, ctx.account);
        facts.expected_runtime = c.attributes?.runtime ?? null;
        await attempt(facts, ['state', 'runtime'], 'GetFunctionConfiguration', async () => {
            const cfg = await call('lambda', 'GetFunctionConfiguration', { FunctionName: arn });
            facts.state = cfg.State ?? null;
            facts.last_update_status = cfg.LastUpdateStatus ?? null;
            facts.runtime = cfg.Runtime ?? null;
            const dlq = cfg.DeadLetterConfig?.TargetArn;
            if (dlq) (ctx.deadLetters[dlq] ||= []).push(cfg.FunctionName);
        });
        await attempt(facts, ['tags'], 'lambda ListTags', async () => {
            facts.tags = tagMap((await call('lambda', 'ListTags', { Resource: arn })).Tags);
        });
    },

    async log_group(c, call, ctx, facts) {
        const name = c.attributes?.id;
        await attempt(facts, ['retention', 'encryption'], 'DescribeLogGroups', async () => {
            const out = await call('logs', 'DescribeLogGroups', { logGroupNamePrefix: name });
            const g = (out.logGroups || []).find((x) => x.logGroupName === name);
            if (!g) throw Object.assign(new Error('not found'), { name: 'LogGroupNotFound' });
            facts.retention_in_days = g.retentionInDays ?? null;
            facts.kms_key_id = g.kmsKeyId ?? null;
        });
        await attempt(facts, ['tags'], 'logs ListTagsForResource', async () => {
            const arn = withAccount(c.native_id, ctx.account);
            facts.tags = tagMap((await call('logs', 'ListTagsForResource', { resourceArn: arn })).tags);
        });
    },

    async metric_alarm(c, call, ctx, facts) {
        await attempt(facts, ['actions'], 'DescribeAlarms', async () => {
            const out = await call('cloudwatch', 'DescribeAlarms', { AlarmNames: [c.attributes?.id] });
            const a = (out.MetricAlarms || [])[0] || (out.CompositeAlarms || [])[0];
            if (!a) throw Object.assign(new Error('not found'), { name: 'AlarmNotFound' });
            facts.actions_enabled = a.ActionsEnabled === true;
            facts.alarm_action_count = (a.AlarmActions || []).length;
        });
        await attempt(facts, ['tags'], 'cloudwatch ListTagsForResource', async () => {
            const arn = withAccount(c.native_id, ctx.account);
            facts.tags = tagMap((await call('cloudwatch', 'ListTagsForResource', { ResourceARN: arn })).Tags);
        });
    },

    async event_schedule(c, call, ctx, facts) {
        await attempt(facts, ['state'], 'DescribeRule', async () => {
            facts.state = (await call('events', 'DescribeRule', { Name: c.attributes?.id })).State ?? null;
        });
        await attempt(facts, ['tags'], 'events ListTagsForResource', async () => {
            const arn = withAccount(c.native_id, ctx.account);
            facts.tags = tagMap((await call('events', 'ListTagsForResource', { ResourceARN: arn })).Tags);
        });
    },

    async notification_topic(c, call, ctx, facts) {
        const arn = withAccount(c.native_id, ctx.account);
        await attempt(facts, ['encryption', 'subscriptions'], 'GetTopicAttributes', async () => {
            const at = (await call('sns', 'GetTopicAttributes', { TopicArn: arn })).Attributes || {};
            facts.kms_master_key_id = at.KmsMasterKeyId ?? null;
            facts.subscriptions_confirmed = Number(at.SubscriptionsConfirmed ?? 0);
        });
        await attempt(facts, ['tags'], 'sns ListTagsForResource', async () => {
            facts.tags = tagMap((await call('sns', 'ListTagsForResource', { ResourceArn: arn })).Tags);
        });
    },

    async message_queue(c, call, ctx, facts) {
        const arn = withAccount(c.native_id, ctx.account);
        const url = String(c.attributes?.id || '').replace('/ACCOUNT/', `/${ctx.account}/`);
        facts.dead_letter_for = [...(ctx.deadLetters[arn] || [])].sort();
        await attempt(facts, ['encryption', 'messages'], 'GetQueueAttributes', async () => {
            const at = (await call('sqs', 'GetQueueAttributes', {
                QueueUrl: url,
                AttributeNames: ['SqsManagedSseEnabled', 'KmsMasterKeyId', 'ApproximateNumberOfMessages'],
            })).Attributes || {};
            facts.encrypted = at.SqsManagedSseEnabled === 'true' || Boolean(at.KmsMasterKeyId);
            facts.messages = Number(at.ApproximateNumberOfMessages ?? 0);
        });
        await attempt(facts, ['tags'], 'ListQueueTags', async () => {
            facts.tags = tagMap((await call('sqs', 'ListQueueTags', { QueueUrl: url })).Tags);
        });
    },

    async kv_table(c, call, ctx, facts) {
        const name = c.attributes?.id;
        await attempt(facts, ['status'], 'DescribeTable', async () => {
            const t = (await call('dynamodb', 'DescribeTable', { TableName: name })).Table || {};
            facts.table_status = t.TableStatus ?? null;
            // No SSEDescription means DynamoDB's default AWS-owned key: encrypted.
            facts.sse_status = t.SSEDescription?.Status ?? null;
        });
        await attempt(facts, ['backups'], 'DescribeContinuousBackups', async () => {
            const d = (await call('dynamodb', 'DescribeContinuousBackups', { TableName: name }))
                .ContinuousBackupsDescription;
            facts.pitr_status = d?.PointInTimeRecoveryDescription?.PointInTimeRecoveryStatus ?? null;
        });
    },

    async api_gateway(c, call, ctx, facts) {
        const id = c.attributes?.id;
        await attempt(facts, ['tags'], 'GetApi', async () => {
            facts.tags = tagMap((await call('apigatewayv2', 'GetApi', { ApiId: id })).Tags);
        });
        await attempt(facts, ['stages'], 'GetStages', async () => {
            const items = (await call('apigatewayv2', 'GetStages', { ApiId: id })).Items || [];
            facts.stages = items.map((s) => ({
                name: s.StageName,
                access_log: Boolean(s.AccessLogSettings?.DestinationArn),
            }));
        });
    },

    async identity_provider(c, call, ctx, facts) {
        await attempt(facts, ['mfa', 'deletion_protection', 'tags'], 'DescribeUserPool', async () => {
            const p = (await call('cognito', 'DescribeUserPool', { UserPoolId: c.attributes?.id })).UserPool || {};
            facts.mfa_configuration = p.MfaConfiguration ?? null;
            facts.deletion_protection = p.DeletionProtection ?? null;
            facts.tags = tagMap(p.UserPoolTags);
        });
    },

    async kms_key(c, call, ctx, facts) {
        const arn = withAccount(c.native_id, ctx.account);
        await attempt(facts, ['state'], 'DescribeKey', async () => {
            const m = (await call('kms', 'DescribeKey', { KeyId: arn })).KeyMetadata || {};
            facts.key_state = m.KeyState ?? null;
            facts.key_spec = m.KeySpec ?? null;
            facts.age_days = daysBetween(m.CreationDate, ctx.now);
        });
        // KMS rotates only symmetric keys; asking about any other key errors.
        if (facts.key_spec === 'SYMMETRIC_DEFAULT') {
            await attempt(facts, ['rotation'], 'GetKeyRotationStatus', async () => {
                facts.rotation_enabled = (await call('kms', 'GetKeyRotationStatus', { KeyId: arn }))
                    .KeyRotationEnabled === true;
            });
        }
        await attempt(facts, ['tags'], 'kms ListResourceTags', async () => {
            const tags = (await call('kms', 'ListResourceTags', { KeyId: arn })).Tags || [];
            facts.tags = Object.fromEntries(tags.map((t) => [t.TagKey, t.TagValue]));
        });
    },

    async tls_certificate(c, call, ctx, facts) {
        const arn = withAccount(c.native_id, ctx.account);
        await attempt(facts, ['certificate'], 'DescribeCertificate', async () => {
            const cert = (await call('acm', 'DescribeCertificate', { CertificateArn: arn })).Certificate || {};
            facts.status = cert.Status ?? null;
            facts.renewal_eligibility = cert.RenewalEligibility ?? null;
            facts.days_to_expiry = daysBetween(ctx.now, cert.NotAfter);
        });
        await attempt(facts, ['tags'], 'ListTagsForCertificate', async () => {
            facts.tags = tagMap((await call('acm', 'ListTagsForCertificate', { CertificateArn: arn })).Tags);
        });
    },

    async dns_zone(c, call, ctx, facts) {
        const id = c.attributes?.id;
        await attempt(facts, ['dnssec'], 'GetDNSSEC', async () => {
            const d = await call('route53', 'GetDNSSEC', { HostedZoneId: id });
            facts.serve_signature = d.Status?.ServeSignature ?? null;
            facts.ksk_statuses = (d.KeySigningKeys || []).map((k) => k.Status);
        });
        await attempt(facts, ['tags'], 'route53 ListTagsForResource', async () => {
            const out = await call('route53', 'ListTagsForResource', { ResourceType: 'hostedzone', ResourceId: id });
            facts.tags = tagMap(out.ResourceTagSet?.Tags);
        });
    },

    async audit_log_trail(c, call, ctx, facts) {
        const arn = withAccount(c.native_id, ctx.account);
        await attempt(facts, ['status'], 'GetTrailStatus', async () => {
            const st = await call('cloudtrail', 'GetTrailStatus', { Name: arn });
            facts.is_logging = st.IsLogging === true;
            facts.latest_delivery_error = st.LatestDeliveryError ?? '';
        });
        await attempt(facts, ['config'], 'GetTrail', async () => {
            const t = (await call('cloudtrail', 'GetTrail', { Name: arn })).Trail || {};
            facts.multi_region = t.IsMultiRegionTrail === true;
            facts.log_file_validation = t.LogFileValidationEnabled === true;
        });
        await attempt(facts, ['tags'], 'cloudtrail ListTags', async () => {
            const list = (await call('cloudtrail', 'ListTags', { ResourceIdList: [arn] })).ResourceTagList || [];
            facts.tags = tagMap(list[0]?.TagsList);
        });
    },
    async iam_role(c, call, ctx, facts) {
        const name = c.attributes?.role_name;
        facts.expected_trust_policy_sha256 = c.attributes?.trust_policy_sha256 ?? null;
        await attempt(facts, ['trust_policy', 'tags'], 'GetRole', async () => {
            const r = (await call('iam', 'GetRole', { RoleName: name })).Role || {};
            facts.trust_policy_sha256 = policySha256(r.AssumeRolePolicyDocument);
            facts.tags = tagMap(r.Tags);
        });
        await attempt(facts, ['policies'], 'ListRolePolicies', async () => {
            const live = (await call('iam', 'ListRolePolicies', { RoleName: name })).PolicyNames || [];
            const expected = ctx.components
                .filter((p) => p.type === 'iam_policy' && p.attributes?.attached_to_role === name)
                .map((p) => p.attributes.policy_name);
            [facts.unlisted_inline_policies, facts.missing_inline_policies] = setDiff(expected, live);
        });
        await attempt(facts, ['policies'], 'ListAttachedRolePolicies', async () => {
            const live = ((await call('iam', 'ListAttachedRolePolicies', { RoleName: name })).AttachedPolicies || [])
                .map((p) => redact(p.PolicyArn));
            const expected = (c.attributes?.policies || []).filter((p) => p.policy_arn).map((p) => p.policy_arn);
            [facts.unlisted_managed_policies, facts.missing_managed_policies] =
                setDiff(expected, live).map((l) => l.map(shortName));
        });
    },

    async iam_policy(c, call, ctx, facts) {
        facts.expected_policy_sha256 = c.attributes?.policy_document_sha256 ?? null;
        if (c.attributes?.tf_type === 'aws_iam_policy') {
            const arn = withAccount(c.native_id, ctx.account);
            await attempt(facts, ['policy', 'tags'], 'GetPolicy', async () => {
                const p = (await call('iam', 'GetPolicy', { PolicyArn: arn })).Policy || {};
                facts.tags = tagMap(p.Tags);
                const v = (await call('iam', 'GetPolicyVersion', { PolicyArn: arn, VersionId: p.DefaultVersionId }))
                    .PolicyVersion || {};
                facts.policy_sha256 = policySha256(v.Document);
            });
            return;
        }
        await attempt(facts, ['policy'], 'GetRolePolicy', async () => {
            const out = await call('iam', 'GetRolePolicy', {
                RoleName: c.attributes?.attached_to_role, PolicyName: c.attributes?.policy_name,
            });
            facts.policy_sha256 = policySha256(out.PolicyDocument);
        });
    },

    async iam_user(c, call, ctx, facts) {
        const name = shortName(c.native_id);
        await attempt(facts, ['tags'], 'GetUser', async () => {
            facts.tags = tagMap(((await call('iam', 'GetUser', { UserName: name })).User || {}).Tags);
        });
        await attempt(facts, ['policies'], 'user policies', async () => {
            // The inventory lists no policy on any user: users take theirs from groups.
            const inline = (await call('iam', 'ListUserPolicies', { UserName: name })).PolicyNames || [];
            const attached = ((await call('iam', 'ListAttachedUserPolicies', { UserName: name }))
                .AttachedPolicies || []).map((p) => p.PolicyName);
            facts.direct_policies = [...inline, ...attached].sort();
        });
        await attempt(facts, ['mfa'], 'login profile and MFA', async () => {
            try {
                await call('iam', 'GetLoginProfile', { UserName: name });
                facts.console_access = true;
            } catch (err) {
                // No login profile is an answer, not a failed read.
                if (err.name !== NO_SUCH_ENTITY) throw err;
                facts.console_access = false;
            }
            facts.mfa_devices = ((await call('iam', 'ListMFADevices', { UserName: name })).MFADevices || []).length;
        });
        await attempt(facts, ['access_keys'], 'ListAccessKeys', async () => {
            // Counts and an age only: a key ID never leaves this block. An answer
            // without the list throws, so it is a failed read and not "no keys".
            const keys = (await call('iam', 'ListAccessKeys', { UserName: name })).AccessKeyMetadata;
            const active = keys.filter((k) => !UNUSABLE_KEY.includes(k.Status));
            const ages = active.map((k) => daysBetween(k.CreateDate, ctx.now));
            facts.active_access_keys = active.length;
            facts.inactive_access_keys = keys.length - active.length;
            // One undated active key makes the oldest age unknown.
            facts.oldest_active_key_days = ages.length && !ages.includes(null) ? Math.max(...ages) : null;
        });
    },

    async iam_group(c, call, ctx, facts) {
        const name = c.attributes?.id;
        const expected = c.attributes?.policies || [];
        await attempt(facts, ['policies'], 'group policies', async () => {
            const inline = (await call('iam', 'ListGroupPolicies', { GroupName: name })).PolicyNames || [];
            const attached = ((await call('iam', 'ListAttachedGroupPolicies', { GroupName: name }))
                .AttachedPolicies || []).map((p) => redact(p.PolicyArn));
            // The inventory names a group's inline policies by Terraform address only,
            // so they are compared by count; managed policies by ARN.
            facts.inline_policy_count = inline.length;
            facts.expected_inline_policy_count = expected.filter((p) => !p.policy_arn).length;
            [facts.unlisted_managed_policies, facts.missing_managed_policies] = setDiff(
                expected.filter((p) => p.policy_arn).map((p) => p.policy_arn), attached,
            ).map((l) => l.map(shortName));
        });
    },

    async oidc_provider(c, call, ctx, facts) {
        const arn = withAccount(c.native_id, ctx.account);
        await attempt(facts, ['config', 'tags'], 'GetOpenIDConnectProvider', async () => {
            const p = await call('iam', 'GetOpenIDConnectProvider', { OpenIDConnectProviderArn: arn });
            facts.url = p.Url ?? null;
            facts.client_ids = [...(p.ClientIDList || [])].sort();
            facts.tags = tagMap(p.Tags);
        });
    },

    async account(c, call, ctx, facts) {
        await attempt(facts, ['root'], 'GetAccountSummary', async () => {
            const m = (await call('iam', 'GetAccountSummary', {})).SummaryMap || {};
            facts.root_mfa_enabled = m.AccountMFAEnabled === 1;
            facts.root_access_keys = m.AccountAccessKeysPresent ?? null;
        });
        await attempt(facts, ['password_policy'], 'GetAccountPasswordPolicy', async () => {
            try {
                const p = (await call('iam', 'GetAccountPasswordPolicy', {})).PasswordPolicy || {};
                facts.password_min_length = p.MinimumPasswordLength ?? null;
            } catch (err) {
                // No password policy is an answer, not a failed read.
                if (err.name !== NO_SUCH_ENTITY) throw err;
                facts.password_min_length = null;
            }
        });
    },

    async access_analyzer(c, call, ctx, facts) {
        await attempt(facts, ['status', 'tags'], 'GetAnalyzer', async () => {
            const a = (await call('accessanalyzer', 'GetAnalyzer', { analyzerName: c.attributes?.id })).analyzer || {};
            facts.status = a.status ?? null;
            facts.tags = tagMap(a.tags);
        });
    },

    async threat_detector(c, call, ctx, facts) {
        await attempt(facts, ['status', 'tags'], 'GetDetector', async () => {
            const d = await call('guardduty', 'GetDetector', { DetectorId: c.attributes?.id });
            facts.status = d.Status ?? null;
            facts.tags = tagMap(d.Tags);
        });
    },

    async security_hub(c, call, ctx, facts) {
        const arn = withAccount(c.native_id, ctx.account);
        await attempt(facts, ['status'], 'DescribeHub', async () => {
            facts.hub_enabled = Boolean((await call('securityhub', 'DescribeHub', { HubArn: arn })).HubArn);
        });
        await attempt(facts, ['standards'], 'GetEnabledStandards', async () => {
            const subs = (await call('securityhub', 'GetEnabledStandards', {})).StandardsSubscriptions || [];
            facts.standards_statuses = subs.map((x) => x.StandardsStatus).sort();
        });
    },
};

// [{component, region, input}] for every inventory component with a reader,
// functions first. `call(region, service, operation, params)` performs one read;
// `now` dates key ages and certificate expiry.
async function readStatuses(components, call, account, now = new Date()) {
    const ctx = { account, deadLetters: {}, now, components };
    const out = [];
    const wanted = components
        .filter((c) => READERS[c.type])
        .sort((a, b) => ORDER.indexOf(a.type) - ORDER.indexOf(b.type));
    for (const c of wanted) {
        const region = regionOf(c);
        const facts = {
            type: c.attributes?.tf_type || TF_TYPES[c.type],
            name: c.attributes?.tf_name || c.attributes?.id || c.component_id,
            read_errors: [],
        };
        if (c.attributes?.tf_address) facts.address = c.attributes.tf_address;
        await READERS[c.type](c, (svc, op, params) => call(region, svc, op, params), ctx, facts);
        facts.read_errors = [...new Set(facts.read_errors)];
        out.push({ component: c, region, input: facts });
    }
    return out;
}

module.exports = { readStatuses, READERS, TF_TYPES, normalizePolicy, policySha256 };
