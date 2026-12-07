export type UserRole = 'ADMIN' | 'USER';
export type UserPlan = 'FREE' | 'PRO';
export type IndustryType = 'Healthcare' | 'Finance' | 'Education' | 'Retail' | 'Technology' | 'Other';

export interface User {
  id: number;
  name: string;
  email: string;
  role: UserRole;
  plan: UserPlan;
  industry: IndustryType;
  is_active: boolean;
  created_at: string;
  updated_at: string;
}

export interface AuthResponse {
  access_token: string;
  token_type: string;
  user: User;
}

export interface HealthResponse {
  api?: 'healthy' | 'degraded' | 'failed' | string;
  database?: 'healthy' | 'degraded' | 'failed' | string;
  scheduler?: 'healthy' | 'degraded' | 'failed' | string;
  feeds?: 'healthy' | 'degraded' | 'failed' | string;
  status?: string;
  timestamp?: string;
  version?: string;
}

export interface Threat {
  id: number;
  indicator: string;
  indicator_type: 'ip' | 'domain' | 'url' | 'md5' | 'sha1' | 'sha256' | 'email' | 'cve' | 'CVE' | 'unknown' | string;
  threat_type: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'UNKNOWN';
  risk_score: number;
  confidence_score: number;
  country: string | null;
  country_code: string | null;
  industry: string | null;
  description: string | null;
  first_seen: string;
  last_seen: string;
  is_active: boolean;
  created_at: string;
  updated_at: string;
  source_id?: number | null;
  mappings?: {
    id: number;
    source_id: number;
    external_id?: string | null;
    raw_reference?: string | null;
    source?: {
      id: number;
      name: string;
      source_type?: string;
    } | null;
  }[];
}

export interface ThreatPaginatedResponse {
  items: Threat[];
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
}

export interface DataFreshnessInfo {
  last_indicator_at: string | null;
  freshness_status: 'LIVE' | 'RECENT' | 'NORMAL' | 'STALE' | string;
  age_seconds: number | null;
}

export interface LastFeedSyncInfo {
  source_name: string | null;
  sync_at: string | null;
  duration_ms: number | null;
  indicators_collected: number | null;
  status: string | null;
}

export interface FeedHealthOverview {
  connected: number;
  degraded: number;
  rate_limited: number;
  failed: number;
  not_configured: number;
  total_sources: number;
}

export interface RecentSecurityActivity {
  id: number;
  action: string;
  user_name: string | null;
  details: string | null;
  status: string;
  timestamp: string;
}

export interface DashboardSummary {
  total_threats: number;
  critical_threats: number;
  high_threats: number;
  medium_threats?: number;
  low_threats?: number;
  new_threats_today: number;
  active_sources: number;
  last_sync: string | null;
  data_freshness?: DataFreshnessInfo;
  last_feed_sync?: LastFeedSyncInfo;
  active_watchlist_count?: number;
  open_investigations_count?: number;
  unread_alerts_count?: number;
  feed_health_summary?: FeedHealthOverview;
  recent_security_activities?: RecentSecurityActivity[];
}

export interface TrendItem {
  date: string;
  threat_type: string;
  count: number;
}

export interface TrendsResponse {
  period: string;
  days: number;
  trends: TrendItem[];
}

export interface CountryThreatCount {
  country_code: string;
  country_name: string;
  count: number;
  critical_count?: number;
  top_threat_type?: string | null;
  percentage?: number;
}

export interface ThreatTypeCount {
  threat_type: string;
  count: number;
  percentage?: number;
}

export interface SourceHealth {
  id: number;
  name: string;
  is_active: boolean;
  total_threats: number;
  last_sync: string | null;
  health_status: 'healthy' | 'degraded' | 'syncing' | 'error' | 'unknown';
}

export interface AdminThreatSource {
  id: number;
  name: string;
  source_type: string;
  url: string | null;
  is_active: boolean;
  total_indicators: number;
  last_sync: string | null;
  created_at: string;
}

export interface AdminThreatSourceDetail {
  id: number;
  name: string;
  source_type: string;
  api_url: string | null;
  enabled: boolean;
  status: 'operational' | 'degraded' | 'disabled' | string;
  last_sync: string | null;
  last_success: string | null;
  last_error: string | null;
  records: number;
  created_at: string;
}

export interface AdminDashboardStats {
  total_users: number;
  free_users: number;
  pro_users: number;
  total_threats: number;
  threats_today: number;
  active_feeds: number;
  failed_feeds: number;
  last_successful_ingestion: string | null;
}

export interface ThreatSearchResponse {
  found: boolean;
  query: string;
  cleaned_query: string;
  detected_type?: string;
  is_valid_format: boolean;
  threat: Threat | null;
  sources: string[];
  message: string;
}

export interface TimelineEvent {
  event_type: string;
  title: string;
  timestamp: string;
  description: string;
  source_name?: string | null;
  old_severity?: string | null;
  new_severity?: string | null;
  category?: string | null;
}

export interface ScoreBreakdown {
  multiple_sources: number;
  recent_activity: number;
  known_malware: number;
  known_phishing: number;
  high_confidence: number;
}

export interface ThreatViewRiskScoreResult {
  score: number;
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  recommendation: string;
  breakdown: ScoreBreakdown;
  model_name: string;
  disclaimer: string;
}

export interface RelatedIntelligence {
  same_threat_type: Threat[];
  same_country: Threat[];
}

export interface ThreatDetailResponse {
  threat: Threat;
  sources: string[];
  threatview_risk_score: ThreatViewRiskScoreResult;
  recommendation: string;
  timeline: TimelineEvent[];
  related_intelligence: RelatedIntelligence;
}

export interface AlertItem {
  id: number;
  user_id: number;
  threat_id: number | null;
  alert_type: string;
  title: string;
  message: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  is_read: boolean;
  created_at: string;
  threat?: Threat | null;
}

export interface AlertsListResponse {
  items: AlertItem[];
  total: number;
  unread_count: number;
  skip: number;
  limit: number;
}

export interface Brand {
  id: number;
  user_id: number;
  brand_name: string;
  domain: string;
  enabled: boolean;
  created_at: string;
}

export interface BrandCreatePayload {
  brand_name: string;
  domain: string;
  enabled?: boolean;
}

export type FeedHealthStatus = 'Connected' | 'Degraded' | 'Rate Limited' | 'Failed' | 'Not Configured';

export interface FeedSyncLog {
  id: number;
  source_id: number;
  status: string;
  api_status_code: number | null;
  indicators_collected: number;
  fetched_count: number;
  created_count: number;
  updated_count: number;
  duplicate_count: number;
  rejected_count: number;
  unsupported_count: number;
  quality_status: string | null;
  duration_ms: number | null;
  error_message: string | null;
  triggered_by: string;
  started_at: string;
  completed_at: string | null;
}

export interface FeedHealthItem {
  id: number;
  name: string;
  source_type: string;
  api_url: string | null;
  enabled: boolean;
  is_configured: boolean;
  health_status: FeedHealthStatus;
  connection_status: string;
  normalization_quality: string | null;
  last_sync_at: string | null;
  last_success_at: string | null;
  next_scheduled_sync: string | null;
  indicators_collected: number;
  last_indicators_collected: number;
  last_fetched_count: number;
  last_inserted_count: number;
  last_updated_count: number;
  last_duplicate_count: number;
  last_rejected_count: number;
  last_unsupported_count: number;
  failed_requests_count: number;
  last_error: string | null;
  last_api_status: number | null;
  last_duration_ms: number | null;
  recent_logs: FeedSyncLog[];
}

export interface FeedHealthSummary {
  total_sources: number;
  connected_count: number;
  degraded_count: number;
  rate_limited_count: number;
  failed_count: number;
  not_configured_count: number;
  disabled_count: number;
  total_indicators: number;
  total_failed_requests: number;
  last_sync_at: string | null;
  next_scheduled_sync: string | null;
  scheduler_running: boolean;
  sync_interval_minutes: number;
}

export interface FeedHealthListResponse {
  summary: FeedHealthSummary;
  sources: FeedHealthItem[];
}

export interface FeedSyncLogsPage {
  items: FeedSyncLog[];
  total: number;
  skip: number;
  limit: number;
}

export interface WatchlistItem {
  id: number;
  user_id: number;
  indicator: string;
  indicator_type: 'IP' | 'DOMAIN' | 'URL' | 'HASH' | 'EMAIL' | string;
  note: string | null;
  threat_id: number | null;
  threat_status: 'Active Threat' | 'Inactive Threat' | 'Monitoring' | string;
  severity: string | null;
  risk_score: number | null;
  threat_type: string | null;
  last_seen: string | null;
  created_at: string;
  updated_at: string;
}

export interface WatchlistPage {
  items: WatchlistItem[];
  total: number;
  active_threats_count: number;
  monitoring_count: number;
  skip: number;
  limit: number;
}

export interface WatchlistCreatePayload {
  indicator: string;
  note?: string;
}

export type AlertRuleConditionType =
  | 'SEVERITY_MATCH'
  | 'THREAT_TYPE_MATCH'
  | 'MULTIPLE_SOURCES'
  | 'INDUSTRY_MATCH'
  | 'BRAND_IMPERSONATION';

export type NotificationPreference = 'IN_APP' | 'EMAIL' | 'IN_APP_AND_EMAIL';

export interface AlertRule {
  id: number;
  user_id: number;
  name: string;
  description: string | null;
  condition_type: AlertRuleConditionType;
  severity: string | null;
  threat_type: string | null;
  min_sources: number;
  notification_preference: NotificationPreference;
  enabled: boolean;
  last_triggered_at: string | null;
  trigger_count: number;
  created_at: string;
  updated_at: string;
}

export interface AlertRuleCreatePayload {
  name: string;
  description?: string;
  condition_type: AlertRuleConditionType;
  severity?: string | null;
  threat_type?: string | null;
  min_sources?: number;
  notification_preference: NotificationPreference;
  enabled?: boolean;
}

export interface AlertRuleHistoryItem {
  id: number;
  rule_id: number | null;
  rule_name: string | null;
  threat_id: number | null;
  indicator: string | null;
  alert_type: string;
  title: string;
  message: string;
  severity: string;
  is_read: boolean;
  created_at: string;
}

export interface AlertRuleHistoryPage {
  items: AlertRuleHistoryItem[];
  total: number;
  skip: number;
  limit: number;
}

export type InvestigationStatus =
  | 'Open'
  | 'In Progress'
  | 'Under Review'
  | 'Resolved'
  | 'Closed';

export interface AnalystSummary {
  id: number;
  name: string;
  email: string;
  role: string;
}

export interface LinkedThreat {
  id: number;
  indicator: string;
  indicator_type: string;
  threat_type: string;
  severity: string;
  risk_score: number;
  linked_at: string;
}

export interface InvestigationNote {
  id: number;
  investigation_id: number;
  author_id: number | null;
  author_name: string | null;
  content: string;
  created_at: string;
}

export interface InvestigationActivity {
  id: number;
  investigation_id: number;
  actor_id: number | null;
  actor_name: string | null;
  action: string;
  details: string;
  created_at: string;
}

export interface InvestigationSummary {
  id: number;
  case_number: string;
  title: string;
  description: string | null;
  status: InvestigationStatus;
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL' | string;
  created_by_id: number | null;
  created_by_name: string | null;
  assigned_to_id: number | null;
  assigned_analyst_name: string | null;
  linked_indicators_count: number;
  notes_count: number;
  created_at: string;
  updated_at: string;
}

export interface InvestigationDetail extends InvestigationSummary {
  linked_indicators: LinkedThreat[];
  notes: InvestigationNote[];
  activities: InvestigationActivity[];
}

export interface InvestigationListResponse {
  items: InvestigationSummary[];
  total: number;
  open_count: number;
  in_progress_count: number;
  under_review_count: number;
  resolved_count: number;
  closed_count: number;
  skip: number;
  limit: number;
}

export interface InvestigationCreatePayload {
  title: string;
  description?: string;
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  assigned_to_id?: number | null;
  threat_ids?: number[];
}

export interface AuditLogItem {
  id: number;
  user_id: number | null;
  user_name: string | null;
  user_email: string | null;
  user_role: string | null;
  action: string;
  details: string | null;
  ip_address: string | null;
  status: 'SUCCESS' | 'FAILURE' | 'ERROR' | string;
  created_at: string;
}

export interface AuditLogPage {
  items: AuditLogItem[];
  total: number;
  success_count: number;
  failure_count: number;
  unique_actions: string[];
  skip: number;
  limit: number;
}

export type GraphNodeType = 'IP' | 'DOMAIN' | 'URL' | 'HASH' | 'EMAIL' | 'CVE' | 'CAMPAIGN';

export interface GraphNode {
  id: string;
  threat_id?: number | null;
  label: string;
  node_type: GraphNodeType;
  severity?: string | null;
  risk_score?: number | null;
  threat_type?: string | null;
  is_center: boolean;
  evidence_summary?: string | null;
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  relationship: string;
  evidence: string;
  source_feed: string;
  first_observed?: string | null;
}

export interface IoCRelationshipGraphOut {
  center_threat_id: number;
  nodes: GraphNode[];
  edges: GraphEdge[];
  total_nodes: number;
  total_edges: number;
  evidence_disclaimer: string;
}






