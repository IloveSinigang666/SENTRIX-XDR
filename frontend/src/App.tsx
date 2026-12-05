import { useEffect } from 'react'
import { BrowserRouter, HashRouter, Navigate, Route, Routes } from 'react-router-dom'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { probeService, IS_DESKTOP } from './lib/desktop'
import { Shell } from './components/shell/Shell'
import { LoginPage } from './components/shell/Login'
import { Overview } from './features/overview/Overview'
import { Endpoints } from './features/endpoints/Endpoints'
import { EndpointDetail } from './features/endpoints/EndpointDetail'
import { DetectionCenter } from './features/detections/DetectionCenter'
import { ProcessExplorer } from './features/process/ProcessExplorer'
import { EventExplorer } from './features/events/EventExplorer'
import { Incidents } from './features/incidents/Incidents'
import { ThreatIntel } from './features/intel/ThreatIntel'
import { DetectionRules } from './features/rules/DetectionRules'
import { Entities } from './features/entities/Entities'
import { ResponseCenter } from './features/response/ResponseCenter'
import { AgentManagement } from './features/agents/AgentManagement'
import { Collector } from './features/collector/Collector'
import { Reports } from './features/reports/Reports'
import { AuditLog } from './features/audit/AuditLog'
import { SettingsPage } from './features/settings/Settings'

const queryClient = new QueryClient({
  defaultOptions: {
    queries: { refetchOnWindowFocus: false },
  },
})

/* The packaged desktop app is served from Tauri's asset protocol, where deep
   links cannot be rewritten to index.html; hash routing keeps reloads safe. */
const Router = IS_DESKTOP ? HashRouter : BrowserRouter

export default function App() {
  useEffect(() => {
    if (IS_DESKTOP) void probeService()
  }, [])

  return (
    <QueryClientProvider client={queryClient}>
      <Router>
        <Routes>
          <Route path="/login" element={<LoginPage />} />
          <Route element={<Shell />}>
            <Route index element={<Overview />} />
            <Route path="endpoints" element={<Endpoints />} />
            <Route path="endpoints/:id" element={<EndpointDetail />} />
            <Route path="detections" element={<DetectionCenter />} />
            <Route path="process" element={<ProcessExplorer />} />
            <Route path="events" element={<EventExplorer />} />
            <Route path="entities" element={<Entities />} />
            <Route path="incidents" element={<Incidents />} />
            <Route path="intel" element={<ThreatIntel />} />
            <Route path="rules" element={<DetectionRules />} />
            <Route path="response" element={<ResponseCenter />} />
            <Route path="agents" element={<AgentManagement />} />
            <Route path="collector" element={<Collector />} />
            <Route path="reports" element={<Reports />} />
            <Route path="audit" element={<AuditLog />} />
            <Route path="settings" element={<SettingsPage />} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Route>
        </Routes>
      </Router>
    </QueryClientProvider>
  )
}
