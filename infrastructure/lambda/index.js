// =============================================================================
// RUNTIME KSI SIGNAL EMITTER
// =============================================================================
// This Lambda is the "continuous" half of cATO on this site. The deploy-time
// signal at /.well-known/ksi-signal.json says what was deployed and what was
// validated *at deploy time*. This function validates that the live AWS
// configuration *still matches* that claim, and publishes a fresh runtime
// signal at /.well-known/ksi-signal-runtime.json on every invocation.
//
// Both signals conform to the same schema, so a portfolio consumer joins
// validations on component_refs without caring which emitter produced them.
//
// Policy evaluation uses the same Rego source as the deploy-time gate. The
// CI workflow compiles the policy packages (`infrastructure/policy/`) to `policy.wasm` via
// `opa build -t wasm` and bundles it into this Lambda's deployment zip. At
// runtime the Lambda loads the Wasm module via @open-policy-agent/opa-wasm
// and evaluates each cloud component's live configuration against the same
// rules the deploy gate enforced. There is no JavaScript port of the rules;
// drift between deploy-time and runtime evaluation is therefore structurally
// impossible.
// =============================================================================

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { loadPolicy } = require('@open-policy-agent/opa-wasm');
const {
    S3Client,
    GetBucketEncryptionCommand,
    GetBucketVersioningCommand,
    GetPublicAccessBlockCommand,
    GetBucketTaggingCommand,
    GetObjectCommand,
    PutObjectCommand,
} = require('@aws-sdk/client-s3');
const {
    CloudFrontClient,
    GetDistributionConfigCommand,
} = require('@aws-sdk/client-cloudfront');
const {
    KMSClient,
    SignCommand,
    GetPublicKeyCommand,
    DescribeKeyCommand,
    GetKeyRotationStatusCommand,
    ListResourceTagsCommand,
} = require('@aws-sdk/client-kms');
const {
    SecretsManagerClient,
    DescribeSecretCommand,
} = require('@aws-sdk/client-secrets-manager');
const { LambdaClient, GetFunctionConfigurationCommand, ListTagsCommand } = require('@aws-sdk/client-lambda');
const { CloudWatchLogsClient, DescribeLogGroupsCommand, ListTagsForResourceCommand: LogsListTagsCommand } =
    require('@aws-sdk/client-cloudwatch-logs');
const { CloudWatchClient, DescribeAlarmsCommand, ListTagsForResourceCommand: CwListTagsCommand } =
    require('@aws-sdk/client-cloudwatch');
const { EventBridgeClient, DescribeRuleCommand, ListTagsForResourceCommand: EventsListTagsCommand } =
    require('@aws-sdk/client-eventbridge');
const { SNSClient, GetTopicAttributesCommand, ListTagsForResourceCommand: SnsListTagsCommand } =
    require('@aws-sdk/client-sns');
const { SQSClient, GetQueueAttributesCommand, ListQueueTagsCommand } = require('@aws-sdk/client-sqs');
const { DynamoDBClient, DescribeTableCommand, DescribeContinuousBackupsCommand } = require('@aws-sdk/client-dynamodb');
const { ApiGatewayV2Client, GetApiCommand, GetStagesCommand } = require('@aws-sdk/client-apigatewayv2');
const { CognitoIdentityProviderClient, DescribeUserPoolCommand } = require('@aws-sdk/client-cognito-identity-provider');
const { ACMClient, DescribeCertificateCommand, ListTagsForCertificateCommand } = require('@aws-sdk/client-acm');
const { Route53Client, GetDNSSECCommand, ListTagsForResourceCommand: Route53ListTagsCommand } =
    require('@aws-sdk/client-route-53');
const { CloudTrailClient, GetTrailCommand, GetTrailStatusCommand, ListTagsCommand: TrailListTagsCommand } =
    require('@aws-sdk/client-cloudtrail');
const {
    IAMClient, GetRoleCommand, ListRolePoliciesCommand, ListAttachedRolePoliciesCommand, GetRolePolicyCommand,
    GetPolicyCommand, GetPolicyVersionCommand, GetUserCommand, ListUserPoliciesCommand,
    ListAttachedUserPoliciesCommand, GetLoginProfileCommand, ListMFADevicesCommand, ListAccessKeysCommand,
    ListGroupPoliciesCommand, ListAttachedGroupPoliciesCommand, GetOpenIDConnectProviderCommand, GetAccountSummaryCommand,
    GetAccountPasswordPolicyCommand,
} = require('@aws-sdk/client-iam');
const { AccessAnalyzerClient, GetAnalyzerCommand } = require('@aws-sdk/client-accessanalyzer');
const { GuardDutyClient, GetDetectorCommand } = require('@aws-sdk/client-guardduty');
const { SecurityHubClient, DescribeHubCommand, GetEnabledStandardsCommand } = require('@aws-sdk/client-securityhub');
const { canonicalize } = require('./canonical');
const { readStatuses } = require('./status');
const { computeDivergence, rulesFromInspect } = require('./divergence');
const { accountOf, withAccount } = require('./account');
const { buildSettingsExport } = require('./settings');

// The read-only operations status.js may perform: (service, operation) -> the
// SDK client and command. Nothing outside this table can be called, and the
// Lambda role grants exactly these actions (tests/test_runtime_status_readers.py).
const STATUS_OPERATIONS = {
    lambda: [LambdaClient, { GetFunctionConfiguration: GetFunctionConfigurationCommand, ListTags: ListTagsCommand }],
    logs: [CloudWatchLogsClient, { DescribeLogGroups: DescribeLogGroupsCommand, ListTagsForResource: LogsListTagsCommand }],
    cloudwatch: [CloudWatchClient, { DescribeAlarms: DescribeAlarmsCommand, ListTagsForResource: CwListTagsCommand }],
    events: [EventBridgeClient, { DescribeRule: DescribeRuleCommand, ListTagsForResource: EventsListTagsCommand }],
    sns: [SNSClient, { GetTopicAttributes: GetTopicAttributesCommand, ListTagsForResource: SnsListTagsCommand }],
    sqs: [SQSClient, { GetQueueAttributes: GetQueueAttributesCommand, ListQueueTags: ListQueueTagsCommand }],
    dynamodb: [DynamoDBClient, {
        DescribeTable: DescribeTableCommand, DescribeContinuousBackups: DescribeContinuousBackupsCommand,
    }],
    apigatewayv2: [ApiGatewayV2Client, { GetApi: GetApiCommand, GetStages: GetStagesCommand }],
    cognito: [CognitoIdentityProviderClient, { DescribeUserPool: DescribeUserPoolCommand }],
    kms: [KMSClient, {
        DescribeKey: DescribeKeyCommand, GetKeyRotationStatus: GetKeyRotationStatusCommand,
        ListResourceTags: ListResourceTagsCommand,
    }],
    acm: [ACMClient, {
        DescribeCertificate: DescribeCertificateCommand, ListTagsForCertificate: ListTagsForCertificateCommand,
    }],
    route53: [Route53Client, { GetDNSSEC: GetDNSSECCommand, ListTagsForResource: Route53ListTagsCommand }],
    cloudtrail: [CloudTrailClient, {
        GetTrail: GetTrailCommand, GetTrailStatus: GetTrailStatusCommand, ListTags: TrailListTagsCommand,
    }],
    iam: [IAMClient, {
        GetRole: GetRoleCommand, ListRolePolicies: ListRolePoliciesCommand,
        ListAttachedRolePolicies: ListAttachedRolePoliciesCommand, GetRolePolicy: GetRolePolicyCommand,
        GetPolicy: GetPolicyCommand, GetPolicyVersion: GetPolicyVersionCommand, GetUser: GetUserCommand,
        ListUserPolicies: ListUserPoliciesCommand, ListAttachedUserPolicies: ListAttachedUserPoliciesCommand,
        GetLoginProfile: GetLoginProfileCommand, ListMFADevices: ListMFADevicesCommand,
        ListAccessKeys: ListAccessKeysCommand,
        ListGroupPolicies: ListGroupPoliciesCommand, ListAttachedGroupPolicies: ListAttachedGroupPoliciesCommand,
        GetOpenIDConnectProvider: GetOpenIDConnectProviderCommand, GetAccountSummary: GetAccountSummaryCommand,
        GetAccountPasswordPolicy: GetAccountPasswordPolicyCommand,
    }],
    accessanalyzer: [AccessAnalyzerClient, { GetAnalyzer: GetAnalyzerCommand }],
    guardduty: [GuardDutyClient, { GetDetector: GetDetectorCommand }],
    securityhub: [SecurityHubClient, { DescribeHub: DescribeHubCommand, GetEnabledStandards: GetEnabledStandardsCommand }],
};

// call(region, service, operation, params) for status.js, one client per
// service and region.
function statusCaller(defaultRegion) {
    const clients = new Map();
    return async (region, service, operation, params) => {
        const [Client, commands] = STATUS_OPERATIONS[service] || [];
        const Command = commands?.[operation];
        if (!Command) throw Object.assign(new Error('operation not allowed'), { name: 'OperationNotAllowed' });
        const key = `${service}@${region || defaultRegion}`;
        if (!clients.has(key)) clients.set(key, new Client({ region: region || defaultRegion }));
        return clients.get(key).send(new Command(params));
    };
}

const SIGNAL_VERSION = '1.0.0';
const SCHEMA_URL = 'https://samaydlette.com/.well-known/ksi-signal.schema.json';

// SC-12 manual rotation cadence, for any Secrets Manager secret the inventory
// carries (none today: the app's Anthropic key was removed in SCN-2026-006). A
// third-party credential has no programmatic rotation source, so Secrets
// Manager auto-rotation (CKV2_AWS_57) would not apply. The compensating control
// is a documented annual manual rotation, and THIS check is its automated
// verification: the runtime monitor reads the secret's LastChangedDate and fails
// the validation if the secret has not been rotated within the cadence, so a
// lapsed rotation surfaces as a runtime KSI failure instead of relying on a
// calendar reminder. 365-day cadence + 30-day operational grace before the
// validation goes red.
const SECRET_ROTATION_MAX_AGE_DAYS = 395;

// Lazy-loaded policy. Loaded once per Lambda container, reused across
// invocations within the container's lifetime.
let cachedPolicy = null;
let cachedPolicyVersion = null;

async function getPolicy() {
    if (cachedPolicy) return { policy: cachedPolicy, version: cachedPolicyVersion };
    const wasmPath = path.join(__dirname, 'policy.wasm');
    const wasmBytes = fs.readFileSync(wasmPath);
    cachedPolicy = await loadPolicy(wasmBytes);
    // Parameters-as-data: the enforcement parameters (tag lists, TLS floor)
    // live in the bundle's data document (built from
    // infrastructure/policy/config/data.json), shipped in this zip as
    // policy-data.json. Without it the policy fails closed with config_error,
    // so a packaging mistake surfaces as a red validation, not a silent pass.
    const dataBytes = fs.readFileSync(path.join(__dirname, 'policy-data.json'));
    const policyData = JSON.parse(dataBytes);
    // The exceptions register checks expiry against data.runtime.evaluated_at
    // (kept out of `input` so inputs stay pure resource facts). Without a
    // timestamp no exception is active — fail-safe, never fail-open.
    policyData.runtime = { evaluated_at: new Date().toISOString() };
    cachedPolicy.setData(policyData);
    // Use a stable hash of the wasm + data bytes as the policy version. Two
    // Lambda containers running the same policy produce the same version.
    cachedPolicyVersion = crypto.createHash('sha256').update(wasmBytes).update(dataBytes).digest('hex').slice(0, 12);
    return { policy: cachedPolicy, version: cachedPolicyVersion };
}

// The rules' annotations (`opa inspect`, packaged beside policy.wasm): which
// KSIs and resource types each rule covers. They only feed the live-check count,
// so an unreadable file leaves the count unknown and the run goes on.
function readPolicyRules() {
    try {
        const rules = rulesFromInspect(JSON.parse(fs.readFileSync(path.join(__dirname, 'policy-rules.json'), 'utf8')));
        if (!rules) console.error('policy-rules.json names no rule; the live-check count is unknown');
        return rules;
    } catch (err) {
        console.error(`policy-rules.json could not be read (${err.name}); the live-check count is unknown`);
        return null;
    }
}

// =============================================================================
// LIVE-CONFIG → REGO INPUT TRANSFORMERS
// =============================================================================
// Each transformer queries the AWS API for one cloud component and produces
// the {resource: {...}} shape the Rego gate expects. The Rego rules are
// identical to the ones the deploy-time gate evaluates, so the transformer's
// only job is to make live config look like a Terraform plan resource.
// =============================================================================

const REQUIRED_TAGS = ['Environment', 'CostCenter', 'DataClassification', 'Owner'];

// A failed describe call is NOT evidence that a setting is off. Every attribute
// this transformer cannot read is recorded in `read_errors`, and policy.gate
// turns those into a `resource_read_error` finding instead of letting the
// attribute rules report a security violation on a value never observed.
// Without this, an IAM gap on one bucket is published — signed — as
// "encryption disabled / public access not blocked" against a bucket that is
// correctly configured. The resource is still non-compliant either way, so the
// gate does not fail open; only the stated reason changes, from a fabricated
// control failure to an honest "could not assess".
async function buildS3ResourceInput(s3, bucketName, tfName) {
    const readErrors = [];

    let encryptionEnabled = false;
    try {
        const enc = await s3.send(new GetBucketEncryptionCommand({ Bucket: bucketName }));
        const algorithm = enc?.ServerSideEncryptionConfiguration?.Rules?.[0]
            ?.ApplyServerSideEncryptionByDefault?.SSEAlgorithm;
        encryptionEnabled = algorithm === 'AES256' || algorithm === 'aws:kms';
    } catch (err) {
        // ServerSideEncryptionConfigurationNotFoundError is a real answer:
        // the bucket has no default encryption. Anything else means we did
        // not get an answer at all.
        if (err.name === 'ServerSideEncryptionConfigurationNotFoundError') {
            encryptionEnabled = false;
        } else {
            readErrors.push('encryption');
            console.warn(`GetBucketEncryption failed for ${bucketName}: ${err.name}`);
        }
    }

    let versioningEnabled = false;
    try {
        const ver = await s3.send(new GetBucketVersioningCommand({ Bucket: bucketName }));
        versioningEnabled = ver?.Status === 'Enabled';
    } catch (err) {
        readErrors.push('versioning');
        console.warn(`GetBucketVersioning failed for ${bucketName}: ${err.name}`);
    }

    let publicAccessBlocked = false;
    try {
        const pab = await s3.send(new GetPublicAccessBlockCommand({ Bucket: bucketName }));
        const cfg = pab?.PublicAccessBlockConfiguration ?? {};
        publicAccessBlocked = Boolean(
            cfg.BlockPublicAcls && cfg.BlockPublicPolicy &&
            cfg.IgnorePublicAcls && cfg.RestrictPublicBuckets
        );
    } catch (err) {
        // NoSuchPublicAccessBlockConfiguration is a real answer: no block
        // configuration exists, which is genuinely non-compliant.
        if (err.name === 'NoSuchPublicAccessBlockConfiguration') {
            publicAccessBlocked = false;
        } else {
            readErrors.push('public_access_block');
            console.warn(`GetPublicAccessBlock failed for ${bucketName}: ${err.name}`);
        }
    }

    const tags = {};
    try {
        const tagging = await s3.send(new GetBucketTaggingCommand({ Bucket: bucketName }));
        for (const t of tagging?.TagSet ?? []) tags[t.Key] = t.Value;
    } catch (err) {
        // NoSuchTagSet is a normal AWS response when no tags are set; treat
        // as empty tag map. Rego will flag missing required tags.
        if (err.name !== 'NoSuchTagSet') {
            readErrors.push('tags');
            console.warn(`GetBucketTagging failed for ${bucketName}: ${err.name}`);
        }
    }

    const resource = {
        type: 'aws_s3_bucket',
        name: tfName || bucketName,
        tags,
        encryption_enabled: encryptionEnabled,
        versioning_enabled: versioningEnabled,
        public_access_blocked: publicAccessBlocked,
    };
    // Only present when something actually failed, so the plan-shaped
    // contract and existing fixtures are unchanged.
    if (readErrors.length > 0) resource.read_errors = readErrors;
    return resource;
}

async function buildCloudFrontResourceInput(cf, distributionId, tfName) {
    let viewerProtocolPolicy = '';
    let minimumProtocolVersion = '';
    const tags = {};
    const readErrors = [];

    try {
        const out = await cf.send(new GetDistributionConfigCommand({ Id: distributionId }));
        const cfg = out?.DistributionConfig ?? {};
        viewerProtocolPolicy = cfg?.DefaultCacheBehavior?.ViewerProtocolPolicy ?? '';
        minimumProtocolVersion = cfg?.ViewerCertificate?.MinimumProtocolVersion ?? '';
    } catch (err) {
        // No answer is not a failing answer: report both settings as unread.
        readErrors.push('viewer_protocol_policy', 'minimum_protocol_version');
        console.warn(`GetDistributionConfig failed for ${distributionId}: ${err.name}`);
    }

    // CloudFront tags require a separate API call (cloudfront:ListTagsForResource).
    // The Lambda role does not currently grant that action; the Rego rule for
    // missing tags only applies to S3 buckets in the current policy, so this
    // is acceptable. If the policy expands to require CloudFront tags, the
    // role and this transformer both need to grow.

    const resource = {
        type: 'aws_cloudfront_distribution',
        name: tfName || distributionId,
        tags,
        viewer_protocol_policy: viewerProtocolPolicy,
        minimum_protocol_version: minimumProtocolVersion,
    };
    if (readErrors.length > 0) resource.read_errors = readErrors;
    return resource;
}

// =============================================================================
// POLICY EVALUATION
// =============================================================================
// One Rego evaluation per cloud component. The `compliance_report` rule in
// the terraform.compliance package returns a single object with `compliant`, `total_violations`,
// `violations[]`, and a few summary fields. We extract `compliant` and
// `violations[]` for the KSI signal's validation entry.
// =============================================================================

async function evaluateResource(policy, resourceInput) {
    const result = policy.evaluate({ resource: resourceInput });
    const report = result?.[0]?.result ?? {};
    return {
        compliant: report.compliant !== false,
        violations: Array.isArray(report.violations) ? report.violations : [],
    };
}

// =============================================================================
// SIGNAL CONSTRUCTION
// =============================================================================

function findComponent(components, type, predicate) {
    return components.find((c) => c.type === type && predicate(c));
}

async function streamToString(stream) {
    const chunks = [];
    for await (const chunk of stream) chunks.push(chunk);
    return Buffer.concat(chunks).toString('utf-8');
}

async function readDeploySignal(s3, bucketName) {
    const out = await s3.send(new GetObjectCommand({
        Bucket: bucketName,
        Key: '.well-known/ksi-signal.json',
    }));
    const body = await streamToString(out.Body);
    return JSON.parse(body);
}

// Verify a secret has been rotated within the SC-12 manual-rotation cadence by
// reading its LastChangedDate (metadata only — DescribeSecret returns no secret
// value, so this needs secretsmanager:DescribeSecret but NOT kms:Decrypt).
// Returns a {result, violations} shape mirroring evaluateResource so the caller
// can push it as a validation. Fail-closed: an API error is a 'fail', because an
// unverifiable rotation date is itself a finding.
async function evaluateSecretRotation(sm, secretArn) {
    try {
        const meta = await sm.send(new DescribeSecretCommand({ SecretId: secretArn }));
        // LastChangedDate moves whenever the secret value or metadata changes;
        // fall back to CreatedDate for a never-yet-rotated secret.
        const changed = meta.LastChangedDate || meta.CreatedDate;
        if (!changed) {
            return { result: 'fail', violations: ['secret has no LastChangedDate/CreatedDate to evaluate rotation against'] };
        }
        const ageDays = (Date.now() - new Date(changed).getTime()) / 86400000;
        // Fail closed on an unparseable date: a NaN age must not slip past the
        // threshold comparison (NaN > N is false) and read as a silent pass.
        if (Number.isNaN(ageDays)) {
            return { result: 'fail', violations: ['secret rotation date is unparseable; cannot confirm rotation cadence'] };
        }
        if (ageDays > SECRET_ROTATION_MAX_AGE_DAYS) {
            return {
                result: 'fail',
                violations: [
                    `secret last rotated ${Math.floor(ageDays)} days ago, exceeding the ${SECRET_ROTATION_MAX_AGE_DAYS}-day SC-12 manual-rotation cadence`,
                ],
            };
        }
        return { result: 'pass', violations: [] };
    } catch (err) {
        // The runtime signal is published at /.well-known/; emit only the SDK
        // error name (e.g. AccessDeniedException), never a message that could
        // carry internal detail.
        return { result: 'fail', violations: [`could not read secret rotation metadata: ${err.name || 'UnknownError'}`] };
    }
}

// `collect`, when given, receives the live statuses this run read, so the
// settings export (settings.js) reuses them instead of reading AWS again.
async function buildRuntimeSignal(deploySignal, s3, cf, sm, policy, policyVersion, invokedFunctionArn, statusCall,
                                  collect = null) {
    const components = deploySignal.components ?? [];
    const validations = [];
    let validationIdx = 0;

    // S3 buckets: evaluate every object_store component in the canonical
    // inventory (website origin + access-log bucket), so buckets that only
    // the deploy-time gate used to see are re-validated at runtime too.
    // Discovery comes from the inventory, never a hard-coded bucket name.
    for (const bucket of components.filter((c) => c.type === 'object_store')) {
        const bucketName =
            bucket.attributes?.id ||
            (bucket.native_id?.split(':::').pop()) ||
            process.env.S3_BUCKET;
        if (!bucketName) continue;
        const tfName = bucket.attributes?.tf_name;
        const input = await buildS3ResourceInput(s3, bucketName, tfName);
        const result = await evaluateResource(policy, input);
        validations.push({
            validation_id: `r-${String(validationIdx++).padStart(4, '0')}`,
            policy: { id: 'terraform.compliance', version: `wasm-${policyVersion}` },
            result: result.compliant ? 'pass' : 'fail',
            component_refs: [bucket.component_id],
            violations: result.violations,
        });
    }

    // CloudFront distribution: same pattern.
    const dist = findComponent(components, 'cdn_distribution', () => true);
    if (dist) {
        const distributionId = dist.attributes?.id;
        if (distributionId) {
            const tfName = dist.attributes?.tf_name;
            const input = await buildCloudFrontResourceInput(cf, distributionId, tfName);
            const result = await evaluateResource(policy, input);
            validations.push({
                validation_id: `r-${String(validationIdx++).padStart(4, '0')}`,
                policy: { id: 'terraform.compliance', version: `wasm-${policyVersion}` },
                result: result.compliant ? 'pass' : 'fail',
                component_refs: [dist.component_id],
                violations: result.violations,
            });
        }
    }

    // Secrets Manager: verify the app credential is within its manual-rotation
    // cadence (SC-12). The secret is discovered from the canonical inventory
    // (not a hard-coded ARN), so this generalizes to any secrets_manager
    // component the inventory carries.
    for (const secret of components.filter((c) => c.type === 'secrets_manager')) {
        if (!secret.native_id) continue;
        const result = await evaluateSecretRotation(sm, withAccount(secret.native_id, accountOf(invokedFunctionArn)));
        validations.push({
            validation_id: `r-${String(validationIdx++).padStart(4, '0')}`,
            policy: { id: 'secret.rotation.sc-12', version: `cadence-${SECRET_ROTATION_MAX_AGE_DAYS}d` },
            result: result.result,
            component_refs: [secret.component_id],
            violations: result.violations,
        });
    }

    // Compute and operations resources (VDR-TFR-MVX): the live status of every
    // function, log group, alarm, schedule, topic, queue, table, API and user
    // pool the inventory lists, evaluated by runtime_status.rego.
    if (statusCall) {
        const statuses = await readStatuses(components, statusCall, accountOf(invokedFunctionArn));
        if (collect) collect.push(...statuses);
        for (const { component, input } of statuses) {
            const result = await evaluateResource(policy, input);
            validations.push({
                validation_id: `r-${String(validationIdx++).padStart(4, '0')}`,
                policy: { id: 'terraform.compliance', version: `wasm-${policyVersion}` },
                result: result.compliant ? 'pass' : 'fail',
                component_refs: [component.component_id],
                violations: result.violations,
            });
        }
    }

    const provenance = {
        builder: {
            id: 'aws-lambda://runtime-ksi-emitter',
            run_id: process.env.AWS_LAMBDA_LOG_STREAM_NAME || 'unknown',
            version: process.env.AWS_LAMBDA_FUNCTION_VERSION || 'unknown',
        },
        source: {
            repository: deploySignal.provenance?.source?.repository || 'unknown',
            commit: deploySignal.provenance?.source?.commit || '0000000',
            ref: 'runtime',
        },
    };

    return {
        $schema: SCHEMA_URL,
        signal_version: SIGNAL_VERSION,
        signal_id: crypto.randomUUID(),
        emitted_at: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
        emitter: 'runtime',
        // CDS-CSO-FID: the FedRAMP ID, carried from the deploy signal this run
        // validates (one source: data/cds/offering.json through the inventory).
        ...(deploySignal.fedramp_id ? { fedramp_id: deploySignal.fedramp_id } : {}),
        csp: deploySignal.csp || 'aws',
        system_id: deploySignal.system_id,
        provenance,
        components,
        validations,
        // Inside the signed payload, so the divergence verdict is as
        // tamper-evident as the validations it is derived from.
        divergence: computeDivergence(deploySignal, validations, readPolicyRules()),
    };
}

// =============================================================================
// SIGNING (POAM-002)
// =============================================================================
// The runtime signal is signed with an AWS KMS asymmetric key (ECC NIST P-256,
// SIGN_VERIFY) so a consumer can verify it cryptographically rather than trust
// the well-known URL implicitly. The signature covers the canonical form of the
// signal with `provenance.attestation` absent; the signature object is then
// placed in `provenance.attestation`. A verifier reproduces the canonical bytes
// by deleting `provenance.attestation`, canonicalizing, and checking the
// signature against the published public key. The canonicalization recipe lives
// in ./canonical.js so verifiers and tests can reuse it without the AWS SDK.

// Wrap SPKI DER public-key bytes as PEM.
function derToPem(der) {
    const b64 = Buffer.from(der).toString('base64');
    const lines = b64.match(/.{1,64}/g).join('\n');
    return `-----BEGIN PUBLIC KEY-----\n${lines}\n-----END PUBLIC KEY-----\n`;
}

// Sign the signal in place: returns a copy with provenance.attestation set.
async function signSignal(signal, kms, keyArn) {
    const canonical = Buffer.from(canonicalize(signal), 'utf8');
    const digest = crypto.createHash('sha256').update(canonical).digest();
    const { Signature } = await kms.send(new SignCommand({
        KeyId: keyArn,
        Message: digest,
        MessageType: 'DIGEST',
        SigningAlgorithm: 'ECDSA_SHA_256',
    }));
    return {
        ...signal,
        provenance: {
            ...signal.provenance,
            attestation: {
                type: 'kms-ecdsa-p256',
                algorithm: 'ECDSA_SHA_256',
                key_id: keyArn,
                canonicalization: 'sorted-keys JSON, no whitespace; provenance.attestation omitted before signing',
                signature: Buffer.from(Signature).toString('base64'),
                public_key_url: 'https://samaydlette.com/.well-known/runtime-signing-pubkey.pem',
                signed_at: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
            },
        },
    };
}

// Publish the signing public key so consumers can verify without trusting us.
async function publishPublicKey(kms, s3, bucketName, keyArn) {
    const { PublicKey } = await kms.send(new GetPublicKeyCommand({ KeyId: keyArn }));
    await s3.send(new PutObjectCommand({
        Bucket: bucketName,
        Key: '.well-known/runtime-signing-pubkey.pem',
        Body: derToPem(PublicKey),
        ContentType: 'application/x-pem-file',
        CacheControl: 'public, max-age=300',
    }));
}

// =============================================================================
// HANDLER
// =============================================================================

// Exported for tests (tests/test_runtime_fedramp_id.py); the handler is the entry point.
exports.buildRuntimeSignal = buildRuntimeSignal;

exports.handler = async (event, context) => {
    console.log('Runtime KSI emitter started');

    const bucketName = process.env.S3_BUCKET;
    if (!bucketName) {
        throw new Error('S3_BUCKET env var is required');
    }

    const region = process.env.AWS_REGION || 'us-east-2';
    const s3 = new S3Client({ region });
    // CloudFront API is global, billed in us-east-1.
    const cf = new CloudFrontClient({ region: 'us-east-1' });
    const sm = new SecretsManagerClient({ region });

    const { policy, version: policyVersion } = await getPolicy();
    console.log(`Loaded compiled Rego policy (sha256:${policyVersion}...)`);

    let deploySignal;
    try {
        deploySignal = await readDeploySignal(s3, bucketName);
    } catch (err) {
        console.error('Could not read deploy-time signal', err);
        return {
            statusCode: 503,
            body: JSON.stringify({
                message: 'No deploy-time signal to validate against',
                compliant: false,
                error: err.message,
            }),
        };
    }

    // The inventory names resources with ACCOUNT in place of the account ID;
    // this Lambda's own ARN supplies it wherever a callable ARN is needed (account.js).
    const statuses = [];
    let runtimeSignal = await buildRuntimeSignal(deploySignal, s3, cf, sm, policy, policyVersion,
        context?.invokedFunctionArn, statusCaller(region), statuses);

    // Sign the signal (POAM-002) and publish the verifying public key. The signing
    // key is resolved by its stable alias, derived from the bucket/domain
    // (alias/<domain-with-dashes>-runtime-signing). Deriving it from S3_BUCKET
    // avoids depending on a separately-injected env var; kms:Sign is authorized
    // against the underlying key ARN regardless of resolving via the alias. If
    // signing fails (e.g. the key is unavailable), the signal is published
    // unsigned rather than failing the compliance-monitor run.
    // Publish the public key BEFORE signing, so a signed signal is never
    // published without the key needed to verify it: if either step fails, the
    // signal stays unsigned (the catch leaves runtimeSignal unmodified).
    const signingKeyAlias = 'alias/' + bucketName.replace(/\./g, '-') + '-runtime-signing';
    try {
        const kms = new KMSClient({ region });
        await publishPublicKey(kms, s3, bucketName, signingKeyAlias);
        runtimeSignal = await signSignal(runtimeSignal, kms, signingKeyAlias);
        console.log(`Public key published; runtime signal signed with ${signingKeyAlias}`);
    } catch (err) {
        console.error(`Signing failed (${signingKeyAlias}); publishing unsigned`, err);
    }

    await s3.send(new PutObjectCommand({
        Bucket: bucketName,
        Key: '.well-known/ksi-signal-runtime.json',
        Body: JSON.stringify(runtimeSignal, null, 2) + '\n',
        ContentType: 'application/json',
        CacheControl: 'public, max-age=300',
    }));

    // SCG-ENH-EXP: the live value of every setting the published Secure
    // Configuration Guide says this emitter reads, signed with the same key. A
    // failure here never stops the runtime signal, which is already published;
    // a missing or stale export fails the nightly's scg.compare instead.
    try {
        const guide = JSON.parse(await streamToString((await s3.send(new GetObjectCommand({
            Bucket: bucketName, Key: '.well-known/secure-configuration-guide.json',
        }))).Body));
        let settingsExport = buildSettingsExport(guide, statuses, deploySignal);
        settingsExport = await signSignal(settingsExport, new KMSClient({ region }), signingKeyAlias);
        await s3.send(new PutObjectCommand({
            Bucket: bucketName,
            Key: '.well-known/security-settings.json',
            Body: JSON.stringify(settingsExport, null, 2) + '\n',
            ContentType: 'application/json',
            CacheControl: 'public, max-age=300',
        }));
        console.log(`Security settings exported: ${settingsExport.settings.length} settings`);
    } catch (err) {
        console.error('Security settings export failed', err.name || err);
    }

    const passes = runtimeSignal.validations.filter((v) => v.result === 'pass').length;
    const fails = runtimeSignal.validations.filter((v) => v.result === 'fail').length;
    const compliant = fails === 0;

    console.log(`Runtime signal published: ${passes} pass, ${fails} fail`);

    return {
        statusCode: 200,
        body: JSON.stringify({
            message: 'Runtime KSI signal published',
            compliant,
            signal_id: runtimeSignal.signal_id,
            policy_version: policyVersion,
            validation_summary: { pass: passes, fail: fails },
        }),
    };
};
