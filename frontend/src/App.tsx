import React from 'react';
import { BrowserRouter as Router, Routes, Route, Navigate } from 'react-router-dom';
import { AuthProvider } from './context/AuthContext';
import { ProtectedRoute } from './components/ProtectedRoute';
import { ErrorBoundary } from './components/ErrorBoundary';
import { LandingPage } from './pages/LandingPage';
import { DashboardPage } from './pages/DashboardPage';
import { ThreatExplorerPage } from './pages/ThreatExplorerPage';
import { IoCSearchPage } from './pages/IoCSearchPage';
import { ThreatDetailPage } from './pages/ThreatDetailPage';
import { AlertsPage } from './pages/AlertsPage';
import { BrandMonitoringPage } from './pages/BrandMonitoringPage';
import { ReportsPage } from './pages/ReportsPage';
import { ExportsPage } from './pages/ExportsPage';
import { SettingsPage } from './pages/SettingsPage';
import { UsersAdminPage } from './pages/UsersAdminPage';
import { SystemHealthAdminPage } from './pages/SystemHealthAdminPage';
import { AuditLogsPage } from './pages/AuditLogsPage';
import { AdminDashboardPage } from './pages/AdminDashboardPage';
import { AdminSourcesPage } from './pages/AdminSourcesPage';
import { FeedHealthPage } from './pages/FeedHealthPage';
import { WatchlistPage } from './pages/WatchlistPage';
import { AlertRulesPage } from './pages/AlertRulesPage';
import { InvestigationsPage } from './pages/InvestigationsPage';
import { InvestigationDetailPage } from './pages/InvestigationDetailPage';
import { ProfilePage } from './pages/ProfilePage';
import { LoginPage } from './pages/LoginPage';
import { RegisterPage } from './pages/RegisterPage';
import { SOCLayout } from './layouts/SOCLayout';

export const App: React.FC = () => {
  return (
    <ErrorBoundary>
      <AuthProvider>
        <Router>
        <Routes>
          {/* Public Landing & Auth Routes */}
          <Route path="/" element={<LandingPage />} />
          <Route path="/login" element={<LoginPage />} />
          <Route path="/register" element={<RegisterPage />} />
          
          {/* Protected SOC Dashboard Routes */}
          <Route
            path="/dashboard"
            element={
              <ProtectedRoute>
                <DashboardPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/search"
            element={
              <ProtectedRoute>
                <SOCLayout>
                  <IoCSearchPage />
                </SOCLayout>
              </ProtectedRoute>
            }
          />
          <Route
            path="/ioc-search"
            element={
              <ProtectedRoute>
                <SOCLayout>
                  <IoCSearchPage />
                </SOCLayout>
              </ProtectedRoute>
            }
          />
          <Route
            path="/threats"
            element={
              <ProtectedRoute>
                <SOCLayout>
                  <ThreatExplorerPage />
                </SOCLayout>
              </ProtectedRoute>
            }
          />
          <Route
            path="/threats/:id"
            element={
              <ProtectedRoute>
                <SOCLayout>
                  <ThreatDetailPage />
                </SOCLayout>
              </ProtectedRoute>
            }
          />
          <Route
            path="/alerts"
            element={
              <ProtectedRoute>
                <SOCLayout>
                  <AlertsPage />
                </SOCLayout>
              </ProtectedRoute>
            }
          />
          <Route
            path="/brand-monitoring"
            element={
              <ProtectedRoute>
                <SOCLayout>
                  <BrandMonitoringPage />
                </SOCLayout>
              </ProtectedRoute>
            }
          />
          <Route
            path="/reports"
            element={
              <ProtectedRoute>
                <SOCLayout>
                  <ReportsPage />
                </SOCLayout>
              </ProtectedRoute>
            }
          />
          <Route
            path="/exports"
            element={
              <ProtectedRoute>
                <SOCLayout>
                  <ExportsPage />
                </SOCLayout>
              </ProtectedRoute>
            }
          />
          <Route
            path="/settings"
            element={
              <ProtectedRoute>
                <SOCLayout>
                  <SettingsPage />
                </SOCLayout>
              </ProtectedRoute>
            }
          />
          <Route
            path="/feed-health"
            element={
              <ProtectedRoute>
                <SOCLayout>
                  <FeedHealthPage />
                </SOCLayout>
              </ProtectedRoute>
            }
          />
          <Route
            path="/watchlist"
            element={
              <ProtectedRoute>
                <SOCLayout>
                  <WatchlistPage />
                </SOCLayout>
              </ProtectedRoute>
            }
          />
          <Route
            path="/alert-rules"
            element={
              <ProtectedRoute>
                <SOCLayout>
                  <AlertRulesPage />
                </SOCLayout>
              </ProtectedRoute>
            }
          />
          <Route
            path="/investigations"
            element={
              <ProtectedRoute>
                <SOCLayout>
                  <InvestigationsPage />
                </SOCLayout>
              </ProtectedRoute>
            }
          />
          <Route
            path="/investigations/:id"
            element={
              <ProtectedRoute>
                <SOCLayout>
                  <InvestigationDetailPage />
                </SOCLayout>
              </ProtectedRoute>
            }
          />

          {/* Admin Section Routes */}
          <Route
            path="/admin"
            element={
              <ProtectedRoute requireAdmin>
                <SOCLayout>
                  <AdminDashboardPage />
                </SOCLayout>
              </ProtectedRoute>
            }
          />
          <Route
            path="/admin/users"
            element={
              <ProtectedRoute requireAdmin>
                <SOCLayout>
                  <UsersAdminPage />
                </SOCLayout>
              </ProtectedRoute>
            }
          />
          <Route
            path="/admin/sources"
            element={
              <ProtectedRoute requireAdmin>
                <SOCLayout>
                  <AdminSourcesPage />
                </SOCLayout>
              </ProtectedRoute>
            }
          />
          <Route
            path="/admin/health"
            element={
              <ProtectedRoute requireAdmin>
                <SOCLayout>
                  <SystemHealthAdminPage />
                </SOCLayout>
              </ProtectedRoute>
            }
          />
          <Route
            path="/admin/audit"
            element={
              <ProtectedRoute requireAdmin>
                <SOCLayout>
                  <AuditLogsPage />
                </SOCLayout>
              </ProtectedRoute>
            }
          />
          <Route
            path="/profile"
            element={
              <ProtectedRoute>
                <SOCLayout>
                  <ProfilePage />
                </SOCLayout>
              </ProtectedRoute>
            }
          />

          {/* Fallback Route */}
          <Route path="*" element={<Navigate to="/dashboard" replace />} />
        </Routes>
      </Router>
    </AuthProvider>
    </ErrorBoundary>
  );
};

export default App;
