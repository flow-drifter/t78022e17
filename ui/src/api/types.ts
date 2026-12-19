import type { components, operations } from "./schema";

type S = components["schemas"];

/** An operation's query parameters as core's OpenAPI document types them (enums included). */
export type QueryParams<O extends keyof operations> = NonNullable<operations[O]["data"]["query"]>;

export type AccountPreferences = S["AccountPreferences"];
export type AccountView = S["AccountView"];
export type ActivationFailure = S["ActivationFailure"];
export type Alert = S["Alert"];
export type AlertCounts = S["AlertCounts"];
export type AlertDetail = S["AlertDetail"];
export type AlertEvidenceExport = S["AlertEvidenceExport"];
export type AlertEvidenceSnapshot = S["AlertEvidenceSnapshot"];
export type Attention = S["Attention"];
/** One alert kind as core's catalogue describes it (`GET alert-kinds`, A-9): its area, how it resolves, what it is raised from. */
export type AlertKindView = S["AlertKindView"];
export type BundleDef = S["BundleDef"];
export type BundleFeed = S["BundleFeed"];
export type BundleStatus = S["BundleStatus"];
export type BundleDetail = S["BundleDetail"];
export type BundleSafetyFindings = S["BundleSafetyFindings"];
export type BundleVersion = S["BundleVersion"];
export type CompiledTotals = S["CompiledTotals"];
export type SuricataBuildState = S["SuricataBuildState"];
export type SuricataCoverageItem = S["SuricataCoverageItem"];
export type SuricataCoveragePage = S["SuricataCoveragePage"];
export type SuricataCoverageTotals = S["SuricataCoverageTotals"];
export type SuricataStats = S["SuricataStats"];
export type BrowserListView = S["ListView"];
export type CertificateSummary = S["CertificateSummary"];
export type BrowserExtensionBuilds = S["BrowserExtensionBuilds"];
export type ApplyFileAdd = S["ApplyFileAdd"];
export type ApplyFilesRequest = S["ApplyFilesRequest"];
export type ProbeFilesRequest = S["ProbeFilesRequest"];
export type FileFormatProbe = S["FileFormatProbe"];
export type ListingPage = S["ListingPage"];
export type FeedDailySummary = S["FeedDailySummary"];
export type MatchKindCounts = S["MatchKindCounts"];
export type FormatInfo = S["FormatInfo"];
export type SafetyChecksSettings = S["SafetyChecksSettings"];
export type TrialStart = S["TrialStart"];
export type TrialPromote = S["TrialPromote"];
export type TrialOutcome = S["TrialOutcome"];
export type Chart = S["Chart"];
export type ChartLine = S["Line"];
export type CheckView = S["CheckView"];
export type ConfigChange = S["ConfigChange"];
export type ControllerBody = S["ControllerBody"];
export type ControllerView = S["ControllerView"];
export type Coverage = S["Coverage"];
export type DecodedMessage = S["DecodedMessage"];
export type DiagPage = S["DiagPage"];
export type DiagRecord = S["DiagRecord"];
export type DiagSource = S["DiagSource"];
export type EdgeDef = S["EdgeDef"];
export type EdgeDiagGap = S["EdgeDiagGap"];
export type EdgeDiagPage = S["EdgeDiagPage"];
export type EdgeView = S["EdgeView"];
export type EdgeConfigHeldReason = S["EdgeConfigHeldReason"];
export type EdgeStatusView = S["EdgeStatusView"];
export type EntryView = S["EntryView"];
export type FeedDef = S["FeedDef"];
export type FeedFile = S["FeedFile"];
export type SaveResult = S["SaveResult"];
export type FeedStatus = S["FeedStatus"];
export type FeedPresetView = S["PresetView"];
export type FeedProviderDef = S["FeedProviderDef"];
export type FileSelect = S["FileSelect"];
export type ForwardZoneDef = S["ForwardZoneDef"];
export type IdentityInfo = S["IdentityInfo"];
export type Imported = S["Imported"];
export type Issue = S["Issue"];
export type JobEvent = S["JobEvent"];
export type JobsView = S["JobsView"];
export type LookupProviderDef = S["LookupProviderDef"];
export type ModuleInfo = S["ModuleInfo"];
export type Outcome = S["Outcome"];
export type PendingEdge = S["PendingEdge"];
export type PresetView = S["PresetView"];
export type PresetPending = S["Pending"];
export type ProxyAuth = S["ProxyAuth"];
export type ProxyDef = S["ProxyDef"];
export type ReachableFrom = S["ReachableFrom"];
/** An SQS queue feed providers subscribe to (#322). */
export type SqsQueueDef = S["SqsQueueDef"];
/** An SQS queue's subscribers, counts, errors and alert. */
export type QueueStatus = S["QueueStatus"];
export type ProfileDef = S["ProfileDef"];
export type ProviderCheckView = S["ProviderCheckView"];
export type ProviderFile = S["ProviderFile"];
export type ProviderStatus = S["ProviderStatus"];
export type KChoiceRecord = S["KChoiceRecord"];
export type PublicSuffixItem = S["PublicSuffixView"];
export type PublicSuffixRule = S["PublicSuffixRule"];
export type RefEntityKind = S["EntityKind"];
export type RefItem = S["RefItem"];
export type References = S["References"];
export type ReviewItem = S["ReviewItem"];
export type RotateLanca = S["RotateLanca"];
export type RunRow = S["RunRow"];
export type ScheduleView = S["ScheduleView"];
export type SecretMeta = S["SecretMeta"];
export type SecretValue = S["SecretValue"];
/** A secret as the Secrets page shows it (#122): never its value. */
export type SecretView = S["SecretView"];
export type SecretOnEdge = S["SecretOnEdge"];
export type ServiceUrls = S["ServiceUrls"];
export type Settings = S["Settings"];
export type SettingsView = S["SettingsView"];
export type TrustStoreDef = S["TrustStoreDef"];
export type UiTheme = S["UiTheme"];
export type UpstreamDef = S["UpstreamDef"];
export type UpstreamGroupDef = S["UpstreamGroupDef"];
export type UpstreamPresetInfo = S["UpstreamPresetInfo"];
export type UpstreamHealth = S["UpstreamHealth"];
export type UpstreamPathHealth = S["UpstreamPathHealth"];
export type UpstreamHealthState = S["UpstreamHealthState"];
export type UpstreamGroupHealth = S["UpstreamGroupHealth"];
export type GroupMemberHealth = S["GroupMemberHealth"];
export type ProxyProbeState = S["ProxyProbeState"];
export type ProxySenderProbe = S["ProxySenderProbe"];
export type ProxyTestResult = S["ProxyTestResult"];
export type CrosscheckConflict = S["CrosscheckConflict"];
export type LookupClientState = S["LookupClientState"];
export type LookupFlushed = S["LookupFlushed"];
export type LookupFlushState = S["LookupFlushState"];
export type LookupFlushRecord = S["LookupFlushRecord"];
export type LookupOpenAlert = S["LookupOpenAlert"];
export type LookupInstance = S["LookupInstance"];
export type LookupScopeItem = S["LookupScopeItem"];
export type ProfileLookupScopes = S["ProfileLookupScopes"];
export type VersionView = S["VersionView"];
export type SafetyFinding = S["SafetyFinding"];
export type SafetyFindingKind = S["SafetyFindingKind"];
export type SafetyFindingCounts = S["SafetyFindingCounts"];
export type SafetyCheck = S["SafetyCheck"];
export type ReferenceSafetyFindings = S["ReferenceSafetyFindings"];
export type BuiltMatch = S["BuiltMatch"];
export type Explanation = S["Explanation"];
export type RequestMade = S["RequestMade"];
export type DryRun = S["DryRun"];
// Wave 5 (core 826b4d6): the query log, attribution, trials, evidence, lookups, DNSSEC, the
// extension builds and the config export.
export type LogRecord = S["LogRecord"];
export type LogDetail = S["LogDetail"];
export type LogPage = S["LogPage"];
export type LogTotals = S["LogTotals"];
export type LogReply = S["Reply"];
export type AnswerView = S["AnswerView"];
export type LookupView = S["LookupView"];
export type AttributionView = S["AttributionView"];
export type AttributionMatch = S["Match"];
export type WouldBlockView = S["WouldBlockView"];
export type TopItem = S["TopItem"];
export type SeenDevice = S["Device"];
export type KnownDevice = S["KnownDevice"];
export type QuerySummary = S["Summary"];
export type TrialResults = S["TrialResults"];
export type EvidenceView = S["EvidenceView"];
export type EvidenceCopy = S["EvidenceCopy"];
export type EvidenceAnswer = S["EvidenceAnswer"];
export type EvidenceRule = S["EvidenceRule"];
export type WireExample = S["WireExample"];
export type LookupModuleInfo = S["LookupModuleInfo"];
export type LookupProviderStatus = S["LookupProviderStatus"];
export type SelfTestView = S["SelfTestView"];
export type VerdictSetView = S["VerdictSetView"];
export type TempAllowView = S["TempAllowView"];
export type AllowGrant = S["AllowGrant"];
export type AllowGrantPage = S["AllowGrantPage"];
export type GrantBody = S["GrantBody"];
export type GrantAnswer = S["GrantAnswer"];
export type GuardStatus = S["GuardStatus"];
export type GuardState = S["GuardState"];
export type DnsEndpoint = S["DnsEndpoint"];
export type UnifiEdgeStatus = S["EdgeStatus"];
export type NetworkView = S["NetworkView"];
export type UnifiDeviceView = S["DeviceView"];
export type UnifiClientView = S["ClientView"];
export type BindingView = S["BindingView"];
export type BindingChanges = S["BindingChanges"];
export type PreviewView = S["PreviewView"];
export type PolicyRow = S["PolicyRow"];
export type NetworkPolicy = S["NetworkPolicy"];
export type NetworkPolicyBody = S["NetworkPolicyBody"];
export type WriteView = S["WriteView"];
export type WriteOp = S["WriteOp"];
export type WriteBody = S["WriteBody"];
export type ProfileUsage = S["ProfileUsage"];
export type DeviceProtection = S["Protection"];
export type ApproveEdge = S["ApproveEdge"];
export type BrowserExtensionBuild = S["BrowserExtensionBuild"];
export type DnssecQueue = S["DnssecQueue"];
export type DnssecResult = S["DnssecResult"];
// Instance backup and recovery (decision record 0240).
export type RecoveryOperation = S["Operation"];
export type RecoveryView = S["RecoveryView"];
// Core 720be97: allow states, typed evidence copies, the LAN CA's view and the UI event frames.
export type AllowView = S["AllowView"];
export type AllowState = S["AllowState"];
export type EvidenceRecord = S["EvidenceRecord"];
export type LancaView = S["LancaView"];
/** What one edge's DoT or DoH listener serves, as its edge reports it now (#160: `lanca.listeners`). */
export type ListenerCertView = S["ListenerCertView"];
export type ListenerCertState = S["ListenerCertState"];
export type UiEventFrame = S["UiEventFrame"];
export type TempAllowEvent = S["TempAllowEvent"];
export type DnssecEvent = S["DnssecEvent"];
// Core 07acc1c: the typed `lanca` event naming the root a rotation replaced, and the
// `lanca_served` and `dnssec_queued` events.
export type LancaEvent = S["LancaEvent"];
export type LancaServedEvent = S["LancaServedEvent"];
export type DnssecQueuedEvent = S["DnssecQueuedEvent"];
// Core a3eb6d5: the coalesced `alert` and `feed_run` events (bounded lists of what changed).
export type AlertEvent = S["AlertEvent"];
export type AlertEventItem = S["AlertEventItem"];
export type FeedRunEvent = S["FeedRunEvent"];
export type FeedRunItem = S["FeedRunItem"];
// #12 (decision record 0220): a lookup provider's intent, what it inherits and from where (A-11).
/** `GET lookup-providers/{id}/resolved`, `POST lookup-modules/{module}/resolve`. */
export type ResolvedView = S["View"];
export type ResolvedLayer = S["Layer"];
export type FieldProvenance = S["Provenance"];

/** A page of a cursor-paginated list (api.md §7). */
export interface Page<T> {
  items: T[];
  next_cursor?: string | null;
}

export type Window = "1h" | "6h" | "24h" | "72h";
export const WINDOWS: Window[] = ["1h", "6h", "24h", "72h"];
export const WINDOW_SECONDS: Record<Window, number> = { "1h": 3600, "6h": 21600, "24h": 86400, "72h": 259200 };
