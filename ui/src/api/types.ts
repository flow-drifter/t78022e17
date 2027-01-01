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
export type AlertGroup = S["AlertGroup"];
/** One alert kind as core's catalogue describes it (`GET alert-kinds`, A-9): its area, how it resolves, what it is raised from. */
export type AlertKindView = S["AlertKindView"];
export type BundleDef = S["BundleDef"];
export type BundleFeed = S["BundleFeed"];
export type BundleStatus = S["BundleStatus"];
export type BundleDetail = S["BundleDetail"];
export type BundleSafetyFindings = S["BundleSafetyFindings"];
export type CompiledTotals = S["CompiledTotals"];
export type BrowserListView = S["ListView"];
export type CertificateSummary = S["CertificateSummary"];
export type ApplyFileAdd = S["ApplyFileAdd"];
export type ApplyFilesRequest = S["ApplyFilesRequest"];
export type FileFormatProbe = S["FileFormatProbe"];
export type ListingPage = S["ListingPage"];
export type FeedDailySummary = S["FeedDailySummary"];
export type MatchKindCounts = S["MatchKindCounts"];
export type FormatInfo = S["FormatInfo"];
export type SafetyChecksSettings = S["SafetyChecksSettings"];
export type TrialOutcome = S["TrialOutcome"];
export type Chart = S["Chart"];
export type ChartLine = S["Line"];
export type CheckNow = S["CheckNow"];
export type ControllerBody = S["ControllerBody"];
export type ControllerView = S["ControllerView"];
export type Coverage = S["Coverage"];
export type DecodedMessage = S["DecodedMessage"];
export type DiagPage = S["DiagPage"];
export type DiagArea = S["DiagArea"];
export type DiagSource = S["DiagSource"];
export type EdgeDef = S["EdgeDef"];
export type EdgeDiagPage = S["EdgeDiagPage"];
export type EdgeView = S["EdgeView"];
export type EdgeStatusView = S["EdgeStatusView"];
export type EntryView = S["EntryView"];
export type FeedDef = S["FeedDef"];
export type FormatOptions = S["FormatOptions"];
export type Modes = S["Modes"];
export type ModeSpec = S["ModeSpec"];
export type UpdateGates = S["UpdateGates"];
export type SaveResult = S["SaveResult"];
export type PicketRule = S["PicketRule"];
export type FeedStatus = S["FeedStatus"];
export type FeedUses = S["FeedUses"];
export type IgnorePreview = S["IgnorePreview"];
export type PendingUpdate = S["PendingUpdate"];
export type ParseSummary = S["ParseSummary"];
export type ErrorSample = S["ErrorSample"];
export type PolicyDrop = S["PolicyDrop"];
export type RunDetail = S["RunDetail"];
export type Resolution = S["Resolution"];
export type TypeChange = S["TypeChange"];
export type SkippedCounts = S["SkippedCounts"];
export type SkippedPage = S["SkippedPage"];
export type FeedProviderDef = S["FeedProviderDef"];
export type ForwardZoneDef = S["ForwardZoneDef"];
export type IdentityInfo = S["IdentityInfo"];
export type Imported = S["Imported"];
export type Issue = S["Issue"];
export type JobEvent = S["JobEvent"];
export type LookupProviderDef = S["LookupProviderDef"];
export type ModuleInfo = S["ModuleInfo"];
export type Outcome = S["Outcome"];
export type PendingEdge = S["PendingEdge"];
export type PresetView = S["PresetView"];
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
/** A rule of a feed that cancels rules of other feeds of its bundle (#1345). */
export type CancellerItem = S["CancellerView"];
export type RefEntityKind = S["EntityKind"];
export type RefItem = S["RefItem"];
export type References = S["References"];
export type Discoveries = S["Discoveries"];
export type PendingFeed = S["PendingFeed"];
export type ReviewAction = S["ReviewAction"];
export type ReviewBody = S["ReviewBody"];
export type ReviewResult = S["ReviewResult"];
export type Reviewed = S["Reviewed"];
export type RunRow = S["RunRow"];
export type SecretMeta = S["SecretMeta"];
export type SecretValue = S["SecretValue"];
/** A secret as the Secrets page shows it (#122): never its value. */
export type SecretView = S["SecretView"];
export type Settings = S["Settings"];
export type SettingsView = S["SettingsView"];
export type TrustStoreDef = S["TrustStoreDef"];
export type UpstreamDef = S["UpstreamDef"];
export type UpstreamGroupDef = S["UpstreamGroupDef"];
export type UpstreamPresetInfo = S["UpstreamPresetInfo"];
export type UpstreamHealth = S["UpstreamHealth"];
export type UpstreamPathHealth = S["UpstreamPathHealth"];
export type UpstreamHealthState = S["UpstreamHealthState"];
export type UpstreamGroupHealth = S["UpstreamGroupHealth"];
export type GroupMemberHealth = S["GroupMemberHealth"];
export type ProxyProbeState = S["ProxyProbeState"];
export type ProxyTestResult = S["ProxyTestResult"];
export type CrosscheckConflict = S["CrosscheckConflict"];
export type LookupClientState = S["LookupClientState"];
export type LookupFlushed = S["LookupFlushed"];
export type LookupFlushRecord = S["LookupFlushRecord"];
export type LookupInstance = S["LookupInstance"];
export type LookupProviderStatusSummary = S["LookupProviderStatusSummary"];
export type LookupScopeItem = S["LookupScopeItem"];
export type ProfileLookupScopes = S["ProfileLookupScopes"];
export type AsyncLookup = S["AsyncLookup"];
export type VersionView = S["VersionView"];
export type Waiting = S["Waiting"];
export type WatchedCondition = S["WatchedCondition"];
export type SafetyFinding = S["SafetyFinding"];
export type SafetyCheck = S["SafetyCheck"];
export type Explanation = S["Explanation"];
export type NameCheck = S["NameCheck"];
export type RequestMade = S["RequestMade"];
export type DryRun = S["DryRun"];
// Wave 5 (core 826b4d6): the query log, attribution, trials, evidence, lookups, DNSSEC, the
// extension builds and the config export.
export type LogRecord = S["LogRecord"];
export type LogDetail = S["LogDetail"];
export type LogPage = S["LogPage"];
export type LogTotals = S["LogTotals"];
export type LookupView = S["LookupView"];
export type TopItem = S["TopItem"];
export type SeenDevice = S["Device"];
export type KnownDevice = S["KnownDevice"];
export type TrialResults = S["TrialResults"];
export type EvidenceView = S["EvidenceView"];
export type EvidenceCopy = S["EvidenceCopy"];
export type EvidenceAnswer = S["EvidenceAnswer"];
export type EvidenceRule = S["EvidenceRule"];
export type WireExample = S["WireExample"];
export type LookupModuleInfo = S["LookupModuleInfo"];
export type LookupProviderStatus = S["LookupProviderStatus"];
export type SelfTestView = S["SelfTestView"];
export type TempAllowView = S["TempAllowView"];
export type AllowGrant = S["AllowGrant"];
export type GrantBody = S["GrantBody"];
export type GrantAnswer = S["GrantAnswer"];
export type GuardStatus = S["GuardStatus"];
export type ExternalHealthEntry = S["ExternalHealthEntry"];
export type DnsEndpoint = S["DnsEndpoint"];
export type UnifiEdgeStatus = S["EdgeStatus"];
export type NetworkView = S["NetworkView"];
export type UnifiDeviceView = S["DeviceView"];
export type UnifiClientView = S["ClientView"];
export type BindingView = S["BindingView"];
export type BindingChanges = S["BindingChanges"];
export type PolicyRow = S["PolicyRow"];
export type NetworkPolicy = S["NetworkPolicy"];
export type NetworkPolicyBody = S["NetworkPolicyBody"];
export type WriteView = S["WriteView"];
export type WriteOp = S["WriteOp"];
export type WriteBody = S["WriteBody"];
export type ProfileMember = S["ProfileMember"];
export type ProfileUsage = S["ProfileUsage"];
export type DeviceProtection = S["Protection"];
export type BrowserExtensionBuild = S["BrowserExtensionBuild"];
export type DnssecResult = S["DnssecResult"];
// Instance backup and recovery (decision record 0240).
export type RecoveryOperation = S["Operation"];
export type RecoveryView = S["RecoveryView"];
// Core 720be97: allow states, typed evidence copies, the LAN CA's view and the UI event frames.
export type EvidenceRecord = S["EvidenceRecord"];
/** What one edge's DoT or DoH listener serves, as its edge reports it now (#160: `lanca.listeners`). */
export type ListenerCertView = S["ListenerCertView"];
export type ListenerCertState = S["ListenerCertState"];
export type UiEventFrame = S["UiEventFrame"];
export type TempAllowEvent = S["TempAllowEvent"];
export type DnssecEvent = S["DnssecEvent"];
// Core 07acc1c: the typed `lanca` event naming the root a rotation replaced, and the
// `lanca_served` and `dnssec_queued` events.
export type LancaEvent = S["LancaEvent"];
// Core a3eb6d5: the coalesced `alert` and `feed_run` events (bounded lists of what changed).
export type AlertEvent = S["AlertEvent"];
export type AlertEventItem = S["AlertEventItem"];
export type FeedRunEvent = S["FeedRunEvent"];
export type FeedRunItem = S["FeedRunItem"];
// #12 (decision record 0220): a lookup provider's intent, what it inherits and from where (A-11).
/** `GET lookup-providers/{id}/resolved`, `POST lookup-modules/{module}/resolve`. */
export type ResolvedView = S["View"];

// A plugin, and what an uploaded one would change (`PUT plugins/uploads/{id}`).
export type PluginView = S["PluginView"];
export type PluginSummary = S["Summary"];
/** What going back from a plugin to the built-in module does (`GET plugins/{module}/built-in`). */
export type PluginGoBack = S["GoBack"];
export type PluginSwitchOn = S["SwitchOn"];

/** A page of a cursor-paginated list (api.md §7). */
export interface Page<T> {
  items: T[];
  next_cursor?: string | null;
}

