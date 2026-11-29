import React, { useState, useEffect, useCallback, useMemo } from 'react'
import { formatDateTime } from '../utils/helpers'
import {
  IconWifi,
  IconCpu,
  IconShield,
  IconRefresh,
  IconSearch,
  IconCheck,
  IconX,
  IconAlertTriangle,
  IconInfo,
  IconActivity,
} from '../components/Icons'

const DEFAULT_API_BASE = 'http://127.0.0.1:5000/api'

const formatAuditDetails = details => {
  if (!details) return '—'
  if (typeof details === 'string') return details || '—'
  if (typeof details !== 'object') return String(details)
  const parts = Object.entries(details)
    .filter(([, val]) => val !== null && val !== undefined && val !== '')
    .map(([key, val]) => {
      const label = key.replace(/_/g, ' ')
      const rendered = typeof val === 'object' ? JSON.stringify(val) : String(val)
      return `${label}: ${rendered}`
    })
  return parts.length > 0 ? parts.join(' | ') : '—'
}

export const AdminDashboardView = ({
  apiBaseUrl = DEFAULT_API_BASE,
  setActiveView = null,
  monitoringInterface = null,
  isScannerRunning = false,
  isCaptureRunning = false,
}) => {
  const baseUrl = apiBaseUrl || DEFAULT_API_BASE

  const navigateTo = useCallback(
    viewName => {
      if (typeof setActiveView === 'function') {
        setActiveView(viewName)
      }
    },
    [setActiveView]
  )

  // Authentication & Session State
  const [authToken, setAuthToken] = useState(null)
  const [csrfToken, setCsrfToken] = useState(null)
  const [currentUser, setCurrentUser] = useState(null)
  const [authChecking, setAuthChecking] = useState(true)
  const [loginUsername, setLoginUsername] = useState('')
  const [loginPassword, setLoginPassword] = useState('')
  const [loginLoading, setLoginLoading] = useState(false)
  const [loginError, setLoginError] = useState('')
  const [notification, setNotification] = useState(null)

  // Operational Data States
  const [actionLoading, setActionLoading] = useState(false)
  const [refreshing, setRefreshing] = useState(false)
  const [loadError, setLoadError] = useState('')
  const [overviewData, setOverviewData] = useState(null)
  const [networks, setNetworks] = useState([])
  const [devicesData, setDevicesData] = useState(null)
  const [auditLogs, setAuditLogs] = useState([])

  // Inventory Filters & Monitoring Selection
  const [searchQuery, setSearchQuery] = useState('')
  const [ownershipFilter, setOwnershipFilter] = useState('all') // 'all' | 'organization' | 'authorized'
  const [selectedTargetBssid, setSelectedTargetBssid] = useState('')

  // Modals
  const [networkModal, setNetworkModal] = useState({
    open: false,
    mode: 'register', // 'register' | 'edit'
    bssid: '',
    ssid: '',
    isMyNetwork: true,
    securityType: '',
    channel: '',
    vendor: '',
    notes: '',
    registeredBy: '',
    registeredAt: '',
    isMonitored: false,
  })
  const [confirmModal, setConfirmModal] = useState({
    open: false,
    action: null, // 'unregister' | 'block' | 'disconnect'
    network: null,
    device: null,
    reason: '',
    targetBssid: '',
    targetSsid: '',
  })

  // Role Permissions (UI gating only; backend RBAC remains authoritative)
  const canManageAll = currentUser?.role === 'ADMINISTRATOR'
  const canManageNetworks = ['ADMINISTRATOR', 'SECURITY_ANALYST'].includes(currentUser?.role)
  const canAllowDevice = ['ADMINISTRATOR', 'SECURITY_ANALYST'].includes(currentUser?.role)
  const canBlockDevice = currentUser?.role === 'ADMINISTRATOR'
  const canDisconnectDevice = currentUser?.role === 'ADMINISTRATOR'

  const showNotification = useCallback((message, type = 'info', timeoutMs = 5000) => {
    setNotification({ type, message })
    if (timeoutMs > 0) {
      setTimeout(() => {
        setNotification(prev => (prev?.message === message ? null : prev))
      }, timeoutMs)
    }
  }, [])

  // Authenticated API Fetch Helper
  const adminFetch = useCallback(
    async (endpoint, options = {}) => {
      const url = `${baseUrl}/admin${endpoint}`
      const headers = {
        'Content-Type': 'application/json',
        ...(options.headers || {}),
      }

      if (authToken) {
        headers['Authorization'] = `Bearer ${authToken}`
      }
      if (csrfToken) {
        headers['X-CSRF-Token'] = csrfToken
      }

      const res = await fetch(url, {
        ...options,
        headers,
        credentials: 'include',
      })

      if (res.status === 401) {
        setAuthToken(null)
        setCurrentUser(null)
        sessionStorage.removeItem('aegis_admin_token')
        sessionStorage.removeItem('aegis_csrf_token')
        showNotification('Session expired or authentication required.', 'error')
        throw new Error('Authentication required')
      }

      const data = await res.json().catch(() => ({}))
      if (!res.ok) {
        throw new Error(data.error || data.message || `Request failed (${res.status})`)
      }
      return data
    },
    [baseUrl, authToken, csrfToken, showNotification]
  )

  // Verify Session on Mount
  useEffect(() => {
    const savedToken = sessionStorage.getItem('aegis_admin_token')
    const savedCsrf = sessionStorage.getItem('aegis_csrf_token')

    const checkSession = async () => {
      setAuthChecking(true)
      try {
        const headers = {}
        if (savedToken) headers['Authorization'] = `Bearer ${savedToken}`
        const res = await fetch(`${baseUrl}/admin/auth/session`, {
          headers,
          credentials: 'include',
        })

        if (res.ok) {
          const data = await res.json()
          if (data.ok && data.user) {
            setAuthToken(savedToken)
            setCsrfToken(savedCsrf || data.csrf_token)
            setCurrentUser(data.user)
          }
        } else {
          sessionStorage.removeItem('aegis_admin_token')
          sessionStorage.removeItem('aegis_csrf_token')
        }
      } catch {
        // Server offline
      } finally {
        setAuthChecking(false)
      }
    }

    checkSession()
  }, [baseUrl])

  // Handle Login
  const handleLogin = async e => {
    e?.preventDefault()
    if (!loginUsername || !loginPassword) {
      setLoginError('Please enter username and password.')
      return
    }

    setLoginLoading(true)
    setLoginError('')

    try {
      const res = await fetch(`${baseUrl}/admin/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username: loginUsername.trim(),
          password: loginPassword,
        }),
        credentials: 'include',
      })

      const data = await res.json()
      if (!res.ok || !data.ok) {
        throw new Error(data.error || 'Authentication failed.')
      }

      setAuthToken(data.token)
      setCsrfToken(data.csrf_token)
      setCurrentUser(data.user)
      sessionStorage.setItem('aegis_admin_token', data.token)
      if (data.csrf_token) {
        sessionStorage.setItem('aegis_csrf_token', data.csrf_token)
      }
      setLoginPassword('')
      showNotification(`Signed in as ${data.user.full_name || data.user.username}.`, 'success')
    } catch (err) {
      setLoginError(err.message || 'Login failed.')
    } finally {
      setLoginLoading(false)
    }
  }

  // Handle Logout
  const handleLogout = async () => {
    try {
      await adminFetch('/auth/logout', { method: 'POST' }).catch(() => {})
    } finally {
      setAuthToken(null)
      setCurrentUser(null)
      sessionStorage.removeItem('aegis_admin_token')
      sessionStorage.removeItem('aegis_csrf_token')
      showNotification('Signed out of administration session.', 'info')
    }
  }

  // Load All Administrative Data
  const refreshData = useCallback(async () => {
    if (!currentUser) return
    setRefreshing(true)
    setLoadError('')
    try {
      const results = await Promise.allSettled([
        adminFetch('/wifi/overview'),
        adminFetch('/wifi/networks'),
        adminFetch('/wifi/devices'),
        adminFetch('/audit-logs?limit=25'),
      ])

      const errors = []

      if (results[0].status === 'fulfilled' && results[0].value?.ok) {
        setOverviewData(results[0].value)
      } else if (results[0].status === 'rejected') {
        errors.push(`Overview: ${results[0].reason?.message || 'Request failed'}`)
      }

      if (results[1].status === 'fulfilled' && results[1].value?.ok) {
        setNetworks(results[1].value.networks || [])
      } else if (results[1].status === 'rejected') {
        errors.push(`Inventory: ${results[1].reason?.message || 'Request failed'}`)
      }

      if (results[2].status === 'fulfilled' && results[2].value?.ok) {
        setDevicesData(results[2].value)
      } else if (results[2].status === 'rejected') {
        errors.push(`Infrastructure: ${results[2].reason?.message || 'Request failed'}`)
      }

      if (results[3].status === 'fulfilled' && results[3].value?.ok) {
        setAuditLogs(results[3].value.audit_logs || [])
      } else if (results[3].status === 'rejected') {
        errors.push(`Audit Log: ${results[3].reason?.message || 'Request failed'}`)
      }

      if (errors.length > 0) {
        setLoadError(errors.join(' | '))
      }
    } finally {
      setRefreshing(false)
    }
  }, [currentUser, adminFetch])

  useEffect(() => {
    if (currentUser) {
      refreshData()
    }
  }, [currentUser, refreshData])

  // Derived Administrative Inventories (Strictly separated)
  const managedNetworks = useMemo(
    () => networks.filter(net => net.is_authorized || net.status !== 'UNKNOWN'),
    [networks]
  )

  const unregisteredScannedNetworks = useMemo(
    () => networks.filter(net => net.is_in_scan && !net.is_authorized && net.status === 'UNKNOWN'),
    [networks]
  )

  const filteredManagedNetworks = useMemo(() => {
    return managedNetworks.filter(net => {
      if (ownershipFilter === 'organization' && !net.is_my_network) return false
      if (ownershipFilter === 'authorized' && net.is_my_network) return false

      if (searchQuery.trim()) {
        const q = searchQuery.toLowerCase().trim()
        const matchSsid = (net.ssid || '').toLowerCase().includes(q)
        const matchBssid = (net.bssid || '').toLowerCase().includes(q)
        const matchVendor = (net.vendor || '').toLowerCase().includes(q)
        const matchNotes = (net.notes || '').toLowerCase().includes(q)
        return matchSsid || matchBssid || matchVendor || matchNotes
      }
      return true
    })
  }, [managedNetworks, ownershipFilter, searchQuery])

  const monitoredNetwork = useMemo(
    () =>
      managedNetworks.find(net => net.is_monitored) ||
      overviewData?.monitored_network ||
      null,
    [managedNetworks, overviewData]
  )

  const effectiveTargetBssid = useMemo(() => {
    if (selectedTargetBssid && managedNetworks.some(n => n.bssid === selectedTargetBssid)) {
      return selectedTargetBssid
    }
    return monitoredNetwork?.bssid || managedNetworks[0]?.bssid || ''
  }, [selectedTargetBssid, managedNetworks, monitoredNetwork])

  // Derived Summary & Telemetry States
  const managedCount = managedNetworks.length
  const organizationCount = useMemo(
    () => managedNetworks.filter(n => n.is_my_network || n.status === 'MY_NETWORK').length,
    [managedNetworks]
  )
  const routerStatus = overviewData?.router_status || {}
  const isRouterConfigured = Boolean(routerStatus.configured)
  const captureActive = Boolean(isCaptureRunning || overviewData?.capture_status?.running)
  const scannerActive = Boolean(isScannerRunning || overviewData?.scanner_status?.running)
  const scannerHasData = networks.some(n => n.is_in_scan)

  // Open Register / Edit Network Modal
  const openRegisterModal = (prefill = null) => {
    setNetworkModal({
      open: true,
      mode: 'register',
      bssid: prefill?.bssid || '',
      ssid: prefill?.ssid || '',
      isMyNetwork: true,
      securityType: prefill?.security || '',
      channel: prefill?.channel ? String(prefill.channel) : '',
      vendor: prefill?.vendor && prefill.vendor !== 'Unknown Vendor' ? prefill.vendor : '',
      notes: prefill?.channel ? `Discovered on Channel ${prefill.channel}` : '',
      registeredBy: '',
      registeredAt: '',
      isMonitored: false,
    })
  }

  const openEditModal = net => {
    setNetworkModal({
      open: true,
      mode: 'edit',
      bssid: net.bssid || '',
      ssid: net.ssid || '',
      isMyNetwork: Boolean(net.is_my_network || net.status === 'MY_NETWORK'),
      securityType: net.security || net.security_type || '',
      channel: net.channel ? String(net.channel) : '',
      vendor: net.vendor || '',
      notes: net.notes || '',
      registeredBy: net.registered_by || 'administrator',
      registeredAt: net.registered_at || '',
      isMonitored: Boolean(net.is_monitored),
    })
  }

  // Save (Register or Update) Managed Network
  const handleSaveNetwork = async e => {
    e?.preventDefault()
    if (!canManageNetworks) {
      showNotification('Security Analyst or Administrator privilege required.', 'error')
      return
    }
    if (!networkModal.bssid.trim() || !networkModal.ssid.trim()) {
      showNotification('BSSID and Network Name (SSID) are required.', 'error')
      return
    }

    try {
      setActionLoading(true)
      const data = await adminFetch('/wifi/networks/register', {
        method: 'POST',
        body: JSON.stringify({
          bssid: networkModal.bssid.trim(),
          ssid: networkModal.ssid.trim(),
          is_my_network: networkModal.isMyNetwork,
          security_type: networkModal.securityType.trim(),
          channel: networkModal.channel.trim(),
          vendor: networkModal.vendor.trim(),
          notes: networkModal.notes.trim(),
        }),
      })

      if (data.ok) {
        showNotification(
          data.message ||
            (networkModal.mode === 'edit'
              ? 'Managed network details updated.'
              : 'Network registered in administrative inventory.'),
          'success'
        )
        setNetworkModal(prev => ({ ...prev, open: false }))
        await refreshData()
      }
    } catch (err) {
      showNotification(err.message, 'error')
    } finally {
      setActionLoading(false)
    }
  }

  // Set Monitoring Target
  const handleSetMonitored = async bssid => {
    if (!canManageNetworks) {
      showNotification('Security Analyst or Administrator privilege required.', 'error')
      return
    }
    if (!bssid) return
    try {
      setActionLoading(true)
      const data = await adminFetch('/wifi/networks/set-monitored', {
        method: 'POST',
        body: JSON.stringify({ bssid }),
      })
      if (data.ok) {
        showNotification(data.message || 'Monitoring target updated.', 'success')
        await refreshData()
      }
    } catch (err) {
      showNotification(err.message, 'error')
    } finally {
      setActionLoading(false)
    }
  }

  // Disable Monitoring Target
  const handleDisableMonitoring = async () => {
    if (!canManageNetworks) {
      showNotification('Security Analyst or Administrator privilege required.', 'error')
      return
    }
    try {
      setActionLoading(true)
      const data = await adminFetch('/wifi/networks/clear-monitored', {
        method: 'POST',
        body: JSON.stringify({}),
      })
      if (data.ok) {
        showNotification(data.message || 'Monitoring target disabled.', 'info')
        await refreshData()
      }
    } catch (err) {
      showNotification(err.message, 'error')
    } finally {
      setActionLoading(false)
    }
  }

  // Allow Device (Router-Integrated Access Control)
  const handleAllowDevice = async (mac, deviceName = '', targetBssid = '') => {
    if (!canAllowDevice) {
      showNotification('Security Analyst or Administrator privilege required.', 'error')
      return
    }
    try {
      setActionLoading(true)
      const data = await adminFetch('/wifi/devices/allow', {
        method: 'POST',
        body: JSON.stringify({
          mac_address: mac,
          device_name: deviceName,
          target_bssid: targetBssid,
        }),
      })
      if (data.ok) {
        showNotification(data.message || `Device ${mac} marked as Authorized.`, 'success')
        await refreshData()
      }
    } catch (err) {
      showNotification(err.message, 'error')
    } finally {
      setActionLoading(false)
    }
  }

  // Confirmation Modal Action Executor (Unregister / Block / Disconnect)
  const handleExecuteConfirm = async () => {
    const { action, network, device, reason, targetBssid } = confirmModal

    try {
      setActionLoading(true)
      if (action === 'unregister' && network) {
        const data = await adminFetch('/wifi/networks/unregister', {
          method: 'POST',
          body: JSON.stringify({ bssid: network.bssid }),
        })
        if (data.ok) {
          showNotification(data.message || `Network ${network.bssid} unregistered.`, 'info')
        }
      } else if (action === 'block' && device) {
        const data = await adminFetch('/wifi/devices/block', {
          method: 'POST',
          body: JSON.stringify({
            mac_address: device.mac_address,
            reason: reason || 'Administrator blocked device',
            target_bssid: targetBssid || device.network_bssid,
            confirmed: true,
          }),
        })
        showNotification(data.message || `Device ${device.mac_address} blocked.`, data.ok ? 'success' : 'error')
      } else if (action === 'disconnect' && device) {
        const data = await adminFetch('/wifi/devices/disconnect', {
          method: 'POST',
          body: JSON.stringify({
            mac_address: device.mac_address,
            target_bssid: targetBssid || device.network_bssid,
            confirmed: true,
          }),
        })
        showNotification(data.message || `Device ${device.mac_address} disconnected.`, data.ok ? 'success' : 'error')
      }

      setConfirmModal({
        open: false,
        action: null,
        network: null,
        device: null,
        reason: '',
        targetBssid: '',
        targetSsid: '',
      })
      await refreshData()
    } catch (err) {
      showNotification(err.message, 'error')
    } finally {
      setActionLoading(false)
    }
  }

  // --------------------------------------------------------------------------
  // AUTHENTICATION CHECKING SCREEN
  // --------------------------------------------------------------------------
  if (authChecking) {
    return (
      <div className="admin-loading-canvas">
        <div className="admin-spinner" />
        <div className="admin-loading-text">Verifying Administrator Session...</div>
      </div>
    )
  }

  // --------------------------------------------------------------------------
  // AUTHENTICATION GATEWAY (Unauthenticated)
  // --------------------------------------------------------------------------
  if (!currentUser) {
    return (
      <div className="admin-login-wrapper">
        <div className="admin-login-card">
          <div className="admin-login-header">
            <div className="admin-brand-icon">
              <IconShield />
            </div>
            <h2>AegisWLAN Administration</h2>
            <p>Administrative Asset Control &amp; Governance Console</p>
          </div>

          {loginError && (
            <div className="admin-login-error-banner">
              <IconAlertTriangle />
              <span>{loginError}</span>
            </div>
          )}

          <form className="admin-login-form" onSubmit={handleLogin}>
            <div className="admin-form-group">
              <label>Administrator Username</label>
              <input
                type="text"
                autoFocus
                placeholder="e.g. admin"
                value={loginUsername}
                onChange={e => setLoginUsername(e.target.value)}
                disabled={loginLoading}
                required
              />
            </div>

            <div className="admin-form-group">
              <label>Password</label>
              <input
                type="password"
                placeholder="••••••••••••"
                value={loginPassword}
                onChange={e => setLoginPassword(e.target.value)}
                disabled={loginLoading}
                required
              />
            </div>

            <button type="submit" className="admin-login-submit-btn" disabled={loginLoading}>
              {loginLoading ? (
                <>
                  <span className="btn-spinner" /> Authenticating...
                </>
              ) : (
                'Sign In to Console'
              )}
            </button>
          </form>

          <div className="admin-login-footer">
            <div className="admin-login-hint">
              <IconInfo />
              <span>Initial administrator password is in <code>backend/data/initial_admin_credential.txt</code></span>
            </div>
          </div>
        </div>
      </div>
    )
  }

  // --------------------------------------------------------------------------
  // ADMINISTRATIVE CONTROL PANEL
  // --------------------------------------------------------------------------
  return (
    <div className="admin-dashboard-page" aria-label="Admin Dashboard">
      {/* Toast Notification */}
      {notification && (
        <div className={`wifi-admin-toast toast-${notification.type}`}>
          <div className="toast-icon">
            {notification.type === 'success' && <IconCheck />}
            {notification.type === 'error' && <IconAlertTriangle />}
            {notification.type === 'info' && <IconInfo />}
          </div>
          <span className="toast-msg">{notification.message}</span>
          <button className="toast-close" onClick={() => setNotification(null)} type="button">
            <IconX />
          </button>
        </div>
      )}

      {/* Header Panel */}
      <section className="panel admin-header-panel">
        <div className="admin-header-row">
          <div className="admin-header-titles">
            <h2 className="page-title">Administrative Control Panel</h2>
            <p className="page-subtitle">
              Managed wireless inventory, monitoring target configuration, infrastructure status, and audit trail
            </p>
          </div>

          <div className="admin-header-actions">
            <div className="operator-badge-wrap">
              <span className="operator-name">{currentUser.full_name || currentUser.username}</span>
              <span className={`operator-role-badge role-${currentUser.role.toLowerCase()}`}>
                {currentUser.role.replace('_', ' ')}
              </span>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={handleLogout}
                title="Sign out of administration session"
              >
                Log Out
              </button>
              <button
                type="button"
                className="btn btn-primary btn-sm admin-refresh-btn"
                onClick={refreshData}
                disabled={refreshing}
                title="Refresh administrative state"
              >
                <IconRefresh />
                <span>{refreshing ? 'Refreshing...' : 'Refresh'}</span>
              </button>
            </div>
          </div>
        </div>
      </section>

      {/* API Error Banner (No fabricated fallback data) */}
      {loadError && (
        <div className="admin-info-banner banner-warning" role="alert">
          <div className="banner-icon">
            <IconAlertTriangle />
          </div>
          <div className="banner-content">
            <h4>Unable to retrieve complete administrative state</h4>
            <p>{loadError}</p>
          </div>
        </div>
      )}

      {/* A. Administrative Overview (4 Compact KPI Cards) */}
      <section className="admin-summary-cards" aria-label="Administrative Overview">
        <div className="panel admin-card">
          <div className="admin-card-header">
            <span className="card-label">Managed Networks</span>
            <div className="card-icon-wrap icon-blue">
              <IconWifi size={15} />
            </div>
          </div>
          <div className="card-value">{managedCount}</div>
          <div className="card-hint">Registered APs in admin inventory</div>
        </div>

        <div className="panel admin-card">
          <div className="admin-card-header">
            <span className="card-label">Organization Networks</span>
            <div className="card-icon-wrap icon-green">
              <IconShield size={15} />
            </div>
          </div>
          <div className="card-value">{organizationCount}</div>
          <div className="card-hint">Designated organization-owned APs</div>
        </div>

        <div className="panel admin-card">
          <div className="admin-card-header">
            <span className="card-label">Monitoring Configuration</span>
            <div className="card-icon-wrap icon-teal">
              <IconActivity size={15} />
            </div>
          </div>
          <div className={`card-value ${!monitoredNetwork ? 'card-value-muted' : ''}`}>
            {monitoredNetwork ? 'Target Assigned' : 'Unassigned'}
          </div>
          <div className="card-hint">
            {monitoredNetwork
              ? `${monitoredNetwork.ssid} • ${captureActive ? 'Capture Running' : 'Capture Idle'}`
              : `No target • ${captureActive ? 'Capture Running' : 'Capture Idle'}`}
          </div>
        </div>

        <div className="panel admin-card">
          <div className="admin-card-header">
            <span className="card-label">Infrastructure Status</span>
            <div className="card-icon-wrap icon-orange">
              <IconCpu size={15} />
            </div>
          </div>
          <div className={`card-value ${!isRouterConfigured ? 'card-value-unavailable' : ''}`}>
            {isRouterConfigured ? (routerStatus.status || 'Configured') : 'Not Configured'}
          </div>
          <div className="card-hint">
            {isRouterConfigured
              ? `${routerStatus.router_type || 'Router'} (${routerStatus.host || 'Connected'})`
              : 'Router integration not connected'}
          </div>
        </div>
      </section>

      {/* B. Managed Network Inventory (Main Section) */}
      <section className="panel admin-section" aria-label="Managed Network Inventory">
        <div className="admin-section-header">
          <div className="section-title-wrap">
            <h3 className="section-title">Managed Network Inventory</h3>
            <p className="section-subtitle">
              Authoritative inventory of administrator-registered wireless access points
            </p>
          </div>

          <div className="section-actions-wrap">
            <div className="admin-search-box">
              <IconSearch />
              <input
                type="text"
                placeholder="Search SSID, BSSID, notes..."
                value={searchQuery}
                onChange={e => setSearchQuery(e.target.value)}
                aria-label="Search managed network inventory"
              />
              {searchQuery && (
                <button
                  type="button"
                  className="search-clear-btn"
                  onClick={() => setSearchQuery('')}
                  aria-label="Clear search"
                >
                  <IconX />
                </button>
              )}
            </div>

            <div className="filter-chips">
              <button
                type="button"
                className={`filter-chip ${ownershipFilter === 'all' ? 'active' : ''}`}
                onClick={() => setOwnershipFilter('all')}
              >
                All ({managedNetworks.length})
              </button>
              <button
                type="button"
                className={`filter-chip ${ownershipFilter === 'organization' ? 'active' : ''}`}
                onClick={() => setOwnershipFilter('organization')}
              >
                Organization ({organizationCount})
              </button>
              <button
                type="button"
                className={`filter-chip ${ownershipFilter === 'authorized' ? 'active' : ''}`}
                onClick={() => setOwnershipFilter('authorized')}
              >
                Authorized ({managedCount - organizationCount})
              </button>
            </div>

            {canManageNetworks && (
              <button
                type="button"
                className="btn btn-primary btn-sm"
                onClick={() => openRegisterModal()}
                disabled={actionLoading}
              >
                + Register Network
              </button>
            )}
          </div>
        </div>

        {managedNetworks.length === 0 ? (
          <div className="admin-empty-state">
            <div className="empty-icon">
              <IconShield />
            </div>
            <h4>No networks have been registered</h4>
            <p>
              The administrative asset inventory is empty. Register organization-owned or authorized access points to track ownership and configure monitoring targets.
            </p>
            {canManageNetworks && (
              <div className="empty-actions">
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  onClick={() => openRegisterModal()}
                >
                  + Register Network
                </button>
              </div>
            )}
          </div>
        ) : filteredManagedNetworks.length === 0 ? (
          <div className="admin-empty-state">
            <p>No managed networks match the active search or ownership filter.</p>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() => {
                setOwnershipFilter('all')
                setSearchQuery('')
              }}
            >
              Clear Filter
            </button>
          </div>
        ) : (
          <div className="admin-table-container">
            <table className="admin-table">
              <thead>
                <tr>
                  <th>Network Name / SSID</th>
                  <th>BSSID</th>
                  <th>Network Ownership</th>
                  <th>Security Type</th>
                  <th>Monitoring Configuration</th>
                  <th>Registration Date</th>
                  <th style={{ textAlign: 'right' }}>Administrative Actions</th>
                </tr>
              </thead>
              <tbody>
                {filteredManagedNetworks.map(net => {
                  const isOrg = Boolean(net.is_my_network || net.status === 'MY_NETWORK')
                  const isMonitored = Boolean(net.is_monitored)

                  return (
                    <tr key={net.bssid} className={isMonitored ? 'row-selected' : ''}>
                      <td>
                        <div className="ssid-wrap">
                          <span className="ssid-name">{net.ssid || 'Unnamed Network'}</span>
                          {!net.is_in_scan && (
                            <span className="vendor-pill" title="Not observed in latest RF scan">
                              Out of Range
                            </span>
                          )}
                        </div>
                      </td>
                      <td>
                        <div className="bssid-wrap">
                          <span className="mono-text">{net.bssid}</span>
                        </div>
                      </td>
                      <td>
                        <span className={`badge ${isOrg ? 'badge-success' : 'badge-info'}`}>
                          {isOrg ? 'Organization-Owned' : 'Authorized'}
                        </span>
                      </td>
                      <td>
                        <span className="security-tag">{net.security || net.security_type || 'Unspecified'}</span>
                      </td>
                      <td>
                        {isMonitored ? (
                          <span className="badge badge-primary">Monitoring Target</span>
                        ) : (
                          <span className="admin-muted-text">Not Targeted</span>
                        )}
                      </td>
                      <td className="mono-text">
                        {net.registered_at ? formatDateTime(net.registered_at) : 'N/A'}
                      </td>
                      <td style={{ textAlign: 'right' }}>
                        <div className="action-buttons-inline">
                          <button
                            type="button"
                            className="btn btn-secondary btn-xs"
                            onClick={() => openEditModal(net)}
                          >
                            {canManageNetworks ? 'View / Edit' : 'View'}
                          </button>

                          {canManageNetworks && !isMonitored && (
                            <button
                              type="button"
                              className="btn btn-secondary btn-xs"
                              onClick={() => handleSetMonitored(net.bssid)}
                              disabled={actionLoading}
                            >
                              Set Target
                            </button>
                          )}

                          {canManageNetworks && isMonitored && (
                            <button
                              type="button"
                              className="btn btn-secondary btn-xs"
                              onClick={handleDisableMonitoring}
                              disabled={actionLoading}
                            >
                              Disable Monitoring
                            </button>
                          )}

                          {canManageAll && (
                            <button
                              type="button"
                              className="btn btn-danger-outline btn-xs"
                              onClick={() =>
                                setConfirmModal({
                                  open: true,
                                  action: 'unregister',
                                  network: net,
                                  device: null,
                                  reason: '',
                                  targetBssid: net.bssid,
                                  targetSsid: net.ssid,
                                })
                              }
                              disabled={actionLoading}
                            >
                              Unregister
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* C. Unregistered Network Review (Compact Secondary Section) */}
      <section className="panel admin-section admin-compact-section" aria-label="Unregistered Networks Requiring Review">
        <div className="admin-section-header">
          <div className="section-title-wrap">
            <h3 className="section-title">Unregistered Networks Requiring Review</h3>
            <p className="section-subtitle">
              Scanner-detected access points absent from the registered inventory ({unregisteredScannedNetworks.length})
            </p>
          </div>
          {typeof setActiveView === 'function' && (
            <button
              type="button"
              className="btn btn-secondary btn-xs"
              onClick={() => navigateTo('WiFi Scan')}
            >
              Open Wi-Fi Scan &rarr;
            </button>
          )}
        </div>

        {unregisteredScannedNetworks.length === 0 ? (
          <div className="admin-compact-empty">
            {scannerHasData
              ? 'All scanner-detected access points are currently registered in the managed inventory.'
              : 'No scanner results available for review. Run a wireless scan on the Wi-Fi Scan page to discover nearby access points.'}
          </div>
        ) : (
          <div className="admin-table-container admin-compact-table-wrap">
            <table className="admin-table admin-compact-table">
              <thead>
                <tr>
                  <th>SSID</th>
                  <th>BSSID</th>
                  <th>Vendor</th>
                  <th>Signal</th>
                  <th style={{ textAlign: 'right' }}>Action</th>
                </tr>
              </thead>
              <tbody>
                {unregisteredScannedNetworks.map(net => (
                  <tr key={net.bssid}>
                    <td>
                      <span className="ssid-name">{net.ssid || 'Hidden Network'}</span>
                    </td>
                    <td className="mono-text">{net.bssid}</td>
                    <td>{net.vendor && net.vendor !== 'Unknown Vendor' ? net.vendor : 'Unknown'}</td>
                    <td className="mono-text">{net.signal ? `${net.signal} dBm` : 'N/A'}</td>
                    <td style={{ textAlign: 'right' }}>
                      {canManageNetworks ? (
                        <button
                          type="button"
                          className="btn btn-secondary btn-xs"
                          onClick={() => openRegisterModal(net)}
                          disabled={actionLoading}
                        >
                          Register
                        </button>
                      ) : (
                        <span className="admin-muted-text">Review Only</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* D & E: Administrative Configuration & Infrastructure Grid */}
      <div className="admin-two-col-grid">
        {/* D. Monitoring Management */}
        <section className="panel admin-section" aria-label="Monitoring Management">
          <div className="admin-section-header">
            <div className="section-title-wrap">
              <h3 className="section-title">Monitoring Management</h3>
              <p className="section-subtitle">
                Administrative target assignment (separate from live packet capture)
              </p>
            </div>
          </div>

          <div className="admin-kv-grid">
            <div className="admin-kv-item">
              <span className="admin-kv-label">Configured Monitoring Target</span>
              <strong className="admin-kv-val">
                {monitoredNetwork ? monitoredNetwork.ssid : 'None Assigned'}
              </strong>
            </div>

            <div className="admin-kv-item">
              <span className="admin-kv-label">Target BSSID</span>
              <strong className="admin-kv-val mono-text">
                {monitoredNetwork?.bssid || 'N/A'}
              </strong>
            </div>

            <div className="admin-kv-item">
              <span className="admin-kv-label">Monitoring Assignment Status</span>
              <strong className="admin-kv-val">
                <span className={`badge ${monitoredNetwork ? 'badge-primary' : 'badge-warning'}`}>
                  {monitoredNetwork ? 'Target Assigned' : 'Unassigned'}
                </span>
              </strong>
            </div>

            <div className="admin-kv-item">
              <span className="admin-kv-label">Configuration Timestamp</span>
              <strong className="admin-kv-val mono-text">
                {overviewData?.monitoring_config_timestamp
                  ? formatDateTime(overviewData.monitoring_config_timestamp)
                  : monitoredNetwork?.registered_at
                  ? formatDateTime(monitoredNetwork.registered_at)
                  : 'Not recorded'}
              </strong>
            </div>
          </div>

          <div className="admin-runtime-notice">
            <span className="admin-kv-label">Active Capture State:</span>{' '}
            <strong>
              {captureActive
                ? `Active packet capture running${monitoringInterface ? ` (${monitoringInterface})` : ''}`
                : scannerActive
                ? 'Spectrum scanner active (packet capture idle)'
                : 'Packet capture is not running'}
            </strong>
            <span className="admin-muted-text">
              {' '}— Setting a monitoring target records administrative preference only; packet capture is controlled in Live Monitor.
            </span>
          </div>

          {canManageNetworks && (
            <div className="admin-inline-controls">
              <select
                className="admin-select"
                value={effectiveTargetBssid}
                onChange={e => setSelectedTargetBssid(e.target.value)}
                disabled={managedNetworks.length === 0 || actionLoading}
                aria-label="Select monitoring target network"
              >
                {managedNetworks.length === 0 ? (
                  <option value="">No registered networks available</option>
                ) : (
                  managedNetworks.map(net => (
                    <option key={net.bssid} value={net.bssid}>
                      {net.ssid} ({net.bssid})
                    </option>
                  ))
                )}
              </select>

              <button
                type="button"
                className="btn btn-primary btn-sm"
                onClick={() => handleSetMonitored(effectiveTargetBssid)}
                disabled={!effectiveTargetBssid || actionLoading || managedNetworks.length === 0}
              >
                Set Monitoring Target
              </button>

              {monitoredNetwork && (
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  onClick={handleDisableMonitoring}
                  disabled={actionLoading}
                >
                  Disable Monitoring
                </button>
              )}
            </div>
          )}
        </section>

        {/* E. Infrastructure / Router Management */}
        <section className="panel admin-section" aria-label="Infrastructure / Router Management">
          <div className="admin-section-header">
            <div className="section-title-wrap">
              <h3 className="section-title">Infrastructure / Router Management</h3>
              <p className="section-subtitle">
                Access point controller &amp; router management integration status
              </p>
            </div>
          </div>

          <div className="admin-kv-grid">
            <div className="admin-kv-item">
              <span className="admin-kv-label">Router Integration Status</span>
              <strong className="admin-kv-val">
                <span className={`badge ${isRouterConfigured ? 'badge-success' : 'badge-warning'}`}>
                  {isRouterConfigured ? 'Configured' : 'Not Configured'}
                </span>
              </strong>
            </div>

            <div className="admin-kv-item">
              <span className="admin-kv-label">Router Type</span>
              <strong className="admin-kv-val">
                {isRouterConfigured && routerStatus.router_type !== 'unconfigured'
                  ? routerStatus.router_type
                  : 'None'}
              </strong>
            </div>

            <div className="admin-kv-item">
              <span className="admin-kv-label">Connection Status</span>
              <strong className="admin-kv-val">
                {isRouterConfigured
                  ? devicesData?.router_status || routerStatus.status || 'Configured'
                  : 'Not Connected'}
              </strong>
            </div>

            <div className="admin-kv-item">
              <span className="admin-kv-label">Connected-Device Availability</span>
              <strong className="admin-kv-val">
                {isRouterConfigured && devicesData?.router_status === 'CONNECTED'
                  ? `${devicesData?.active_count ?? 0} Active Client(s)`
                  : 'Unavailable'}
              </strong>
            </div>
          </div>

          {!isRouterConfigured ? (
            <div className="admin-info-banner banner-warning" style={{ marginTop: '12px' }}>
              <div className="banner-icon">
                <IconAlertTriangle />
              </div>
              <div className="banner-content">
                <p style={{ margin: 0, fontWeight: 600 }}>
                  Router integration is not configured. Infrastructure-level connected-device management is unavailable.
                </p>
              </div>
            </div>
          ) : devicesData?.devices?.length > 0 ? (
            <div className="admin-table-container" style={{ marginTop: '12px' }}>
              <table className="admin-table admin-compact-table">
                <thead>
                  <tr>
                    <th>Device</th>
                    <th>MAC Address</th>
                    <th>Status</th>
                    <th style={{ textAlign: 'right' }}>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {devicesData.devices.map(dev => (
                    <tr key={dev.mac_address}>
                      <td>
                        <strong>{dev.hostname || dev.device_name || 'Unknown Device'}</strong>
                      </td>
                      <td className="mono-text">{dev.mac_address}</td>
                      <td>
                        <span
                          className={`badge ${
                            dev.authorization_status === 'BLOCKED' || dev.status === 'BLOCKED'
                              ? 'badge-danger'
                              : dev.authorization_status === 'AUTHORIZED' || dev.status === 'AUTHORIZED'
                              ? 'badge-success'
                              : 'badge-warning'
                          }`}
                        >
                          {dev.authorization_status || dev.status || 'UNKNOWN'}
                        </span>
                      </td>
                      <td style={{ textAlign: 'right' }}>
                        <div className="action-buttons-inline">
                          {(dev.authorization_status || dev.status) !== 'AUTHORIZED' && canAllowDevice && (
                            <button
                              type="button"
                              className="btn btn-secondary btn-xs"
                              onClick={() => handleAllowDevice(dev.mac_address, dev.device_name, dev.network_bssid)}
                            >
                              Allow
                            </button>
                          )}
                          {(dev.authorization_status || dev.status) !== 'BLOCKED' && canBlockDevice && (
                            <button
                              type="button"
                              className="btn btn-danger-outline btn-xs"
                              onClick={() =>
                                setConfirmModal({
                                  open: true,
                                  action: 'block',
                                  network: null,
                                  device: dev,
                                  reason: '',
                                  targetBssid: dev.network_bssid,
                                  targetSsid: '',
                                })
                              }
                            >
                              Block
                            </button>
                          )}
                          {canDisconnectDevice && (
                            <button
                              type="button"
                              className="btn btn-secondary btn-xs"
                              onClick={() =>
                                setConfirmModal({
                                  open: true,
                                  action: 'disconnect',
                                  network: null,
                                  device: dev,
                                  reason: '',
                                  targetBssid: dev.network_bssid,
                                  targetSsid: '',
                                })
                              }
                            >
                              Disconnect
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="admin-compact-empty" style={{ marginTop: '12px' }}>
              {devicesData?.message || 'Router configured; zero active client sessions currently reported.'}
            </div>
          )}
        </section>
      </div>

      {/* F. Administrative Activity Log */}
      <section className="panel admin-section" aria-label="Administrative Activity Log">
        <div className="admin-section-header">
          <div className="section-title-wrap">
            <h3 className="section-title">Administrative Activity Log</h3>
            <p className="section-subtitle">
              Audit trail of network registration, removal, monitoring configuration, and authentication events
            </p>
          </div>
        </div>

        {auditLogs.length === 0 ? (
          <div className="admin-empty-state">
            <p>No administrative audit records have been recorded yet.</p>
          </div>
        ) : (
          <div className="admin-table-container">
            <table className="admin-table admin-compact-table">
              <thead>
                <tr>
                  <th>Timestamp</th>
                  <th>Administrator</th>
                  <th>Action</th>
                  <th>Target</th>
                  <th>Details</th>
                </tr>
              </thead>
              <tbody>
                {auditLogs.map((entry, idx) => (
                  <tr key={entry.id || idx}>
                    <td className="mono-text">{formatDateTime(entry.timestamp)}</td>
                    <td>
                      <strong>{entry.actor || 'system'}</strong>
                      {entry.role && (
                        <span className="vendor-pill" style={{ marginLeft: '6px' }}>
                          {entry.role}
                        </span>
                      )}
                    </td>
                    <td>
                      <span className="badge badge-info badge-xs">{entry.action}</span>
                    </td>
                    <td className="mono-text">{entry.target_entity || '—'}</td>
                    <td className="admin-audit-details">{formatAuditDetails(entry.details)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Register / View / Edit Managed Network Modal */}
      {networkModal.open && (
        <div className="admin-modal-overlay">
          <div className="admin-modal-card">
            <div className="admin-modal-header">
              <h4>
                {networkModal.mode === 'edit'
                  ? canManageNetworks
                    ? 'View / Edit Managed Network'
                    : 'Managed Network Details'
                  : 'Register Network in Inventory'}
              </h4>
              <button
                type="button"
                className="modal-close-btn"
                onClick={() => setNetworkModal(prev => ({ ...prev, open: false }))}
              >
                <IconX />
              </button>
            </div>

            <form onSubmit={handleSaveNetwork} className="admin-modal-form">
              <div className="form-group">
                <label>BSSID (MAC Address)</label>
                <input
                  type="text"
                  placeholder="e.g. 00:11:22:33:44:55"
                  value={networkModal.bssid}
                  onChange={e => setNetworkModal(prev => ({ ...prev, bssid: e.target.value }))}
                  disabled={networkModal.mode === 'edit' || !canManageNetworks}
                  required
                />
              </div>

              <div className="form-group">
                <label>Network Name (SSID)</label>
                <input
                  type="text"
                  placeholder="e.g. Corp_Secure_WiFi"
                  value={networkModal.ssid}
                  onChange={e => setNetworkModal(prev => ({ ...prev, ssid: e.target.value }))}
                  disabled={!canManageNetworks}
                  required
                />
              </div>

              <div className="form-group">
                <label>Security Type</label>
                <input
                  type="text"
                  placeholder="e.g. WPA2-Enterprise or WPA3-Personal"
                  value={networkModal.securityType}
                  onChange={e => setNetworkModal(prev => ({ ...prev, securityType: e.target.value }))}
                  disabled={!canManageNetworks}
                />
              </div>

              <div className="form-group checkbox-group">
                <label>
                  <input
                    type="checkbox"
                    checked={networkModal.isMyNetwork}
                    onChange={e => setNetworkModal(prev => ({ ...prev, isMyNetwork: e.target.checked }))}
                    disabled={!canManageNetworks}
                  />
                  <span>Organization-Owned Network</span>
                </label>
              </div>

              <div className="form-group">
                <label>Administrative Notes</label>
                <textarea
                  rows={2}
                  placeholder="e.g. Building A Floor 2 primary AP"
                  value={networkModal.notes}
                  onChange={e => setNetworkModal(prev => ({ ...prev, notes: e.target.value }))}
                  disabled={!canManageNetworks}
                />
              </div>

              {networkModal.mode === 'edit' && (
                <div className="admin-modal-meta">
                  <span>
                    <strong>Registered By:</strong> {networkModal.registeredBy || 'N/A'}
                  </span>
                  <span>
                    <strong>Registered At:</strong>{' '}
                    {networkModal.registeredAt ? formatDateTime(networkModal.registeredAt) : 'N/A'}
                  </span>
                </div>
              )}

              <div className="modal-actions">
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  onClick={() => setNetworkModal(prev => ({ ...prev, open: false }))}
                >
                  {canManageNetworks ? 'Cancel' : 'Close'}
                </button>
                {canManageNetworks && (
                  <button type="submit" className="btn btn-primary btn-sm" disabled={actionLoading}>
                    {networkModal.mode === 'edit' ? 'Save Changes' : 'Register Network'}
                  </button>
                )}
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Confirmation Modal (Unregister / Block / Disconnect) */}
      {confirmModal.open && (
        <div className="admin-modal-overlay">
          <div className="admin-modal-card">
            <div className="admin-modal-header">
              <h4>
                {confirmModal.action === 'unregister'
                  ? 'Confirm Network Unregistration'
                  : confirmModal.action === 'block'
                  ? 'Confirm Device Block'
                  : 'Confirm Device Disconnect'}
              </h4>
              <button
                type="button"
                className="modal-close-btn"
                onClick={() =>
                  setConfirmModal({
                    open: false,
                    action: null,
                    network: null,
                    device: null,
                    reason: '',
                    targetBssid: '',
                    targetSsid: '',
                  })
                }
              >
                <IconX />
              </button>
            </div>

            <div className="admin-modal-body">
              {confirmModal.action === 'unregister' ? (
                <p>
                  Remove <strong>{confirmModal.network?.ssid}</strong> (<code>{confirmModal.network?.bssid}</code>) from the managed administrative inventory?
                </p>
              ) : (
                <>
                  <p>
                    Are you sure you want to {confirmModal.action} device{' '}
                    <strong>{confirmModal.device?.mac_address}</strong>?
                  </p>
                  <p className="modal-warning-sub">
                    Command is dispatched exclusively via the configured router management API.
                  </p>
                  {confirmModal.action === 'block' && (
                    <div className="form-group" style={{ marginTop: '12px' }}>
                      <label>Reason for blocking</label>
                      <input
                        type="text"
                        placeholder="e.g. Unauthorized MAC address"
                        value={confirmModal.reason}
                        onChange={e => setConfirmModal(prev => ({ ...prev, reason: e.target.value }))}
                      />
                    </div>
                  )}
                </>
              )}

              <div className="modal-actions">
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  onClick={() =>
                    setConfirmModal({
                      open: false,
                      action: null,
                      network: null,
                      device: null,
                      reason: '',
                      targetBssid: '',
                      targetSsid: '',
                    })
                  }
                >
                  Cancel
                </button>
                <button
                  type="button"
                  className="btn btn-danger btn-sm"
                  onClick={handleExecuteConfirm}
                  disabled={actionLoading}
                >
                  {confirmModal.action === 'unregister'
                    ? 'Confirm Unregister'
                    : confirmModal.action === 'block'
                    ? 'Confirm Block'
                    : 'Confirm Disconnect'}
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
