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

const { withAccount } = require('./account');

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
};

// [{component, region, input}] for every inventory component with a reader,
// functions first. `call(region, service, operation, params)` performs one read;
// `now` dates key ages and certificate expiry.
async function readStatuses(components, call, account, now = new Date()) {
    const ctx = { account, deadLetters: {}, now };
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

module.exports = { readStatuses, READERS, TF_TYPES };
