import axios from 'axios';
import {
  HealthResponse,
  DashboardSummary,
  TrendsResponse,
  CountryThreatCount,
  ThreatTypeCount,
  SourceHealth,
  ThreatPaginatedResponse,
  ThreatSearchResponse,
  ThreatDetailResponse,
  AlertItem,
  AlertsListResponse,
  Brand,
  BrandCreatePayload,
  User,
  AdminThreatSourceDetail,
  AdminDashboardStats,
  FeedHealthListResponse,
  FeedHealthSummary,
  FeedSyncLogsPage,
  FeedHealthItem,
  WatchlistItem,
  WatchlistPage,
  WatchlistCreatePayload,
  AlertRule,
  AlertRuleCreatePayload,
  AlertRuleHistoryPage,
  AnalystSummary,
  InvestigationCreatePayload,
  InvestigationDetail,
  InvestigationListResponse,
  InvestigationNote,
  AuditLogPage,
  IoCRelationshipGraphOut,
} from '../types';

const API_BASE_URL = import.meta.env.VITE_API_URL || 'http://localhost:8000/api';

export const apiClient = axios.create({
  baseURL: API_BASE_URL,
  headers: {
    'Content-Type': 'application/json',
  },
  timeout: 10000,
});

// Request interceptor to attach JWT token
apiClient.interceptors.request.use(
  (config) => {
    const token = localStorage.getItem('threatview_token');
    if (token) {
      config.headers.Authorization = `Bearer ${token}`;
    }
    return config;
  },
  (error) => Promise.reject(error)
);

// Response interceptor to clear invalid/revoked JWT tokens cleanly on 401
apiClient.interceptors.response.use(
  (response) => response,
  (error) => {
    const statusCode = error?.response?.status;
    const reqUrl: string = error?.config?.url || '';
    if (
      statusCode === 401 &&
      !reqUrl.includes('/auth/login') &&
      !reqUrl.includes('/auth/register')
    ) {
      localStorage.removeItem('threatview_token');
    }
    return Promise.reject(error);
  }
);

/**
 * Checks backend health status via GET /api/health
 */
export const getHealth = async (): Promise<HealthResponse> => {
  try {
    const response = await apiClient.get<HealthResponse>('/health');
    return response.data;
  } catch (error) {
    return {
      api: 'failed',
      database: 'failed',
      scheduler: 'failed',
      feeds: 'failed',
      status: 'unhealthy'
    };
  }
};

/**
 * Dashboard Analytics API calls
 */
export const getDashboardSummary = async (params?: { severity?: string; threat_type?: string; country_code?: string }): Promise<DashboardSummary> => {
  const response = await apiClient.get<DashboardSummary>('/dashboard/summary', { params });
  return response.data;
};

export const getDashboardTrends = async (days: number = 30): Promise<TrendsResponse> => {
  const response = await apiClient.get<TrendsResponse>(`/dashboard/trends?period=${days}`);
  return response.data;
};

export const getDashboardCountries = async (): Promise<CountryThreatCount[]> => {
  const response = await apiClient.get<any>('/dashboard/countries');
  const raw = Array.isArray(response.data) ? response.data : (response.data?.countries || []);
  return raw.map((item: any) => ({
    ...item,
    country_name: item.country_name || item.country || item.country_code,
  }));
};

export const getDashboardThreatTypes = async (): Promise<ThreatTypeCount[]> => {
  const response = await apiClient.get<any>('/dashboard/threat-types');
  const raw = Array.isArray(response.data) ? response.data : (response.data?.distribution || []);
  return raw.map((item: any) => ({
    threat_type: item.threat_type || item.category || 'UNKNOWN',
    count: item.count ?? 0,
    percentage: item.percentage ?? 0,
  }));
};

export const getDashboardSourceHealth = async (): Promise<SourceHealth[]> => {
  const response = await apiClient.get<any>('/dashboard/source-health');
  if (Array.isArray(response.data)) {
    return response.data;
  }
  return response.data?.sources || [];
};

/**
 * Threat Intelligence IoC Explorer API calls
 */
export interface ThreatQueryParams {
  page?: number;
  page_size?: number;
  skip?: number;
  limit?: number;
  search?: string;
  severity?: string;
  threat_type?: string;
  indicator_type?: string;
  country_code?: string;
}

export const getThreats = async (params: ThreatQueryParams = {}): Promise<ThreatPaginatedResponse> => {
  const queryParams: any = { ...params };
  if (params.page != null && params.page_size != null) {
    queryParams.skip = Math.max(0, (params.page - 1) * params.page_size);
    queryParams.limit = params.page_size;
  }
  delete queryParams.page;
  delete queryParams.page_size;
  const response = await apiClient.get<any>('/threats', { params: queryParams });
  const data = response.data || {};
  const limit = data.limit ?? params.page_size ?? 20;
  const skip = data.skip ?? 0;
  return {
    items: data.items || [],
    total: data.total ?? 0,
    page: data.page ?? (Math.floor(skip / limit) + 1),
    page_size: data.page_size ?? limit,
    total_pages: data.total_pages ?? data.pages ?? 1,
  };
};

export const getThreatById = async (id: number): Promise<ThreatDetailResponse> => {
  const response = await apiClient.get<ThreatDetailResponse>(`/threats/${id}`);
  return response.data;
};

export const searchThreatIndicator = async (indicator: string): Promise<ThreatSearchResponse> => {
  const response = await apiClient.get<ThreatSearchResponse>('/threats/search', {
    params: { indicator },
  });
  return response.data;
};

/**
 * Admin Management API calls
 */
export const getAdminDashboardStats = async (): Promise<AdminDashboardStats> => {
  const response = await apiClient.get<AdminDashboardStats>('/admin/dashboard');
  return response.data;
};

export const getAdminSources = async (): Promise<AdminThreatSourceDetail[]> => {
  const response = await apiClient.get<AdminThreatSourceDetail[]>('/admin/sources');
  return response.data;
};

export const updateAdminSourceStatus = async (sourceId: number, enabled: boolean): Promise<AdminThreatSourceDetail> => {
  const response = await apiClient.put<AdminThreatSourceDetail>(`/admin/sources/${sourceId}/status`, { enabled });
  return response.data;
};

export const syncAdminSource = async (sourceId: number): Promise<{ message: string; sync_report: any }> => {
  const response = await apiClient.post(`/admin/sources/${sourceId}/sync`);
  return response.data;
};

export const getAdminUsers = async (search?: string): Promise<User[]> => {
  const response = await apiClient.get<User[]>('/admin/users', {
    params: search ? { search } : {},
  });
  return response.data;
};

export const updateAdminUserPlan = async (userId: number, plan: 'FREE' | 'PRO'): Promise<User> => {
  const response = await apiClient.put<User>(`/admin/users/${userId}/plan`, { plan });
  return response.data;
};

export const updateAdminUserStatus = async (userId: number, isActive: boolean): Promise<User> => {
  const response = await apiClient.put<User>(`/admin/users/${userId}/status`, { is_active: isActive });
  return response.data;
};

/**
 * Alert Management API calls
 */
export interface AlertQueryParams {
  unread_only?: boolean;
  severity?: string;
  skip?: number;
  limit?: number;
}

export const getUserAlerts = async (params: AlertQueryParams = {}): Promise<AlertsListResponse> => {
  const response = await apiClient.get<AlertsListResponse>('/alerts', { params });
  return response.data;
};

export const markAlertAsRead = async (alertId: number): Promise<AlertItem> => {
  const response = await apiClient.put<AlertItem>(`/alerts/${alertId}/read`);
  return response.data;
};

export const markAllAlertsAsRead = async (): Promise<{ message: string }> => {
  const response = await apiClient.post<{ message: string }>('/alerts/read-all');
  return response.data;
};

/**
 * Brand Monitoring API calls
 */
export const getUserBrands = async (): Promise<Brand[]> => {
  const response = await apiClient.get<Brand[]>('/brands');
  return response.data;
};

export const createBrand = async (payload: BrandCreatePayload): Promise<Brand> => {
  const response = await apiClient.post<Brand>('/brands', payload);
  return response.data;
};

export const updateBrand = async (brandId: number, payload: Partial<BrandCreatePayload>): Promise<Brand> => {
  const response = await apiClient.put<Brand>(`/brands/${brandId}`, payload);
  return response.data;
};

export const deleteBrand = async (brandId: number): Promise<void> => {
  await apiClient.delete(`/brands/${brandId}`);
};

/**
 * Feed Health Monitoring API calls
 */
export const getFeedHealth = async (logsLimit = 5): Promise<FeedHealthListResponse> => {
  const response = await apiClient.get<FeedHealthListResponse>('/feeds/health', {
    params: { logs_limit: logsLimit },
  });
  return response.data;
};

export const getFeedHealthSummary = async (): Promise<FeedHealthSummary> => {
  const response = await apiClient.get<FeedHealthSummary>('/feeds/health/summary');
  return response.data;
};

export const getFeedSyncLogs = async (
  sourceId: number,
  skip = 0,
  limit = 20
): Promise<FeedSyncLogsPage> => {
  const response = await apiClient.get<FeedSyncLogsPage>(`/feeds/${sourceId}/logs`, {
    params: { skip, limit },
  });
  return response.data;
};

export const syncFeedSource = async (
  sourceId: number
): Promise<{ message: string; sync_report: Record<string, any>; source: FeedHealthItem | null }> => {
  const response = await apiClient.post(`/feeds/${sourceId}/sync`, {}, { timeout: 30000 });
  return response.data;
};

export const syncAllFeedSources = async (): Promise<{
  message: string;
  reports: Record<string, any>[];
  overview: FeedHealthListResponse;
}> => {
  const response = await apiClient.post('/feeds/sync-all', {}, { timeout: 45000 });
  return response.data;
};

/**
 * Watchlist Management API calls
 */
export const getWatchlist = async (params?: {
  search?: string;
  indicator_type?: string;
  skip?: number;
  limit?: number;
}): Promise<WatchlistPage> => {
  const response = await apiClient.get<WatchlistPage>('/watchlist', { params });
  return response.data;
};

export const addWatchlistItem = async (payload: WatchlistCreatePayload): Promise<WatchlistItem> => {
  const response = await apiClient.post<WatchlistItem>('/watchlist', payload);
  return response.data;
};

export const updateWatchlistItem = async (
  itemId: number,
  note: string | null
): Promise<WatchlistItem> => {
  const response = await apiClient.put<WatchlistItem>(`/watchlist/${itemId}`, { note });
  return response.data;
};

export const removeWatchlistItem = async (itemId: number): Promise<void> => {
  await apiClient.delete(`/watchlist/${itemId}`);
};

/**
 * Custom Alert Rules API calls
 */
export const getAlertRules = async (params?: {
  enabled?: boolean;
  skip?: number;
  limit?: number;
}): Promise<{ items: AlertRule[]; total: number; skip: number; limit: number }> => {
  const response = await apiClient.get('/alert-rules', { params });
  return response.data;
};

export const createAlertRule = async (payload: AlertRuleCreatePayload): Promise<AlertRule> => {
  const response = await apiClient.post<AlertRule>('/alert-rules', payload);
  return response.data;
};

export const updateAlertRule = async (
  ruleId: number,
  payload: Partial<AlertRuleCreatePayload>
): Promise<AlertRule> => {
  const response = await apiClient.put<AlertRule>(`/alert-rules/${ruleId}`, payload);
  return response.data;
};

export const toggleAlertRule = async (ruleId: number): Promise<AlertRule> => {
  const response = await apiClient.patch<AlertRule>(`/alert-rules/${ruleId}/toggle`);
  return response.data;
};

export const deleteAlertRule = async (ruleId: number): Promise<void> => {
  await apiClient.delete(`/alert-rules/${ruleId}`);
};

export const getAlertRuleHistory = async (params?: {
  rule_id?: number;
  skip?: number;
  limit?: number;
}): Promise<AlertRuleHistoryPage> => {
  const response = await apiClient.get<AlertRuleHistoryPage>('/alert-rules/history', { params });
  return response.data;
};

/**
 * Incident Investigation Management API calls
 */
export const getInvestigationAnalysts = async (): Promise<AnalystSummary[]> => {
  const response = await apiClient.get<AnalystSummary[]>('/investigations/analysts');
  return response.data;
};

export const getInvestigations = async (params?: {
  status?: string;
  search?: string;
  assigned_to_me?: boolean;
  skip?: number;
  limit?: number;
}): Promise<InvestigationListResponse> => {
  const response = await apiClient.get<InvestigationListResponse>('/investigations', { params });
  return response.data;
};

export const createInvestigation = async (
  payload: InvestigationCreatePayload
): Promise<InvestigationDetail> => {
  const response = await apiClient.post<InvestigationDetail>('/investigations', payload);
  return response.data;
};

export const getInvestigationDetail = async (
  investigationId: number
): Promise<InvestigationDetail> => {
  const response = await apiClient.get<InvestigationDetail>(`/investigations/${investigationId}`);
  return response.data;
};

export const updateInvestigation = async (
  investigationId: number,
  payload: {
    title?: string;
    description?: string;
    status?: string;
    severity?: string;
    assigned_to_id?: number | null;
    unassign?: boolean;
  }
): Promise<InvestigationDetail> => {
  const response = await apiClient.put<InvestigationDetail>(
    `/investigations/${investigationId}`,
    payload
  );
  return response.data;
};

export const linkInvestigationIndicators = async (
  investigationId: number,
  threatIds: number[]
): Promise<InvestigationDetail> => {
  const response = await apiClient.post<InvestigationDetail>(
    `/investigations/${investigationId}/indicators`,
    { threat_ids: threatIds }
  );
  return response.data;
};

export const unlinkInvestigationIndicator = async (
  investigationId: number,
  threatId: number
): Promise<InvestigationDetail> => {
  const response = await apiClient.delete<InvestigationDetail>(
    `/investigations/${investigationId}/indicators/${threatId}`
  );
  return response.data;
};

export const addInvestigationNote = async (
  investigationId: number,
  content: string
): Promise<InvestigationNote> => {
  const response = await apiClient.post<InvestigationNote>(
    `/investigations/${investigationId}/notes`,
    { content }
  );
  return response.data;
};

/**
 * Audit Trail API calls (Admin only)
 */
export const getAuditLogs = async (params?: {
  action?: string;
  status?: string;
  user_id?: number;
  search?: string;
  skip?: number;
  limit?: number;
}): Promise<AuditLogPage> => {
  const response = await apiClient.get<AuditLogPage>('/audit', { params });
  return response.data;
};

/**
 * IoC Relationship Graph API
 */
export const getThreatRelationshipGraph = async (
  threatId: number
): Promise<IoCRelationshipGraphOut> => {
  const response = await apiClient.get<IoCRelationshipGraphOut>(
    `/threats/${threatId}/graph`
  );
  return response.data;
};




