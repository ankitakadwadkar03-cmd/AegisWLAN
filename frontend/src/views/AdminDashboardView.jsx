import React, { useState, useEffect, useCallback, useMemo } from 'react'
import {
  formatDateTime,
} from '../utils/helpers'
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
} from '../components/Icons'

const DEFAULT_API_BASE = 'http://127.0.0.1:5000/api'

export const AdminDashboardView = ({
  apiBaseUrl = DEFAULT_API_BASE,
  setActiveView = null,
  _monitoringInterface = null,
  _isScannerRunning = false,
  _isCaptureRunning = false,
  _mlLiveStatus = null,
}) => {
  const baseUrl = apiBaseUrl || DEFAULT_API_BASE

  // Safe navigation helper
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
  const [_permissions, setPermissions] = useState([])
  const [authChecking, setAuthChecking] = useState(true)
  const [loginUsername, setLoginUsername] = useState('')
  const [loginPassword, setLoginPassword] = useState('')
  const [loginLoading, setLoginLoading] = useState(false)
  const [loginError, setLoginError] = useState('')
  const [notification, setNotification] = useState(null)

  // Operational Data States
  const [loading, setLoading] = useState(false)
  const [refreshing, setRefreshing] = useState(false)
  const [overviewData, setOverviewData] = useState(null)
  const [networks, setNetworks] = useState([])
  const [devicesData, setDevicesData] = useState(null)
  const [activityData, setActivityData] = useState(null)

  // Selection & Filters
  const [selectedNetwork, setSelectedNetwork] = useState(null)
  const [searchQuery, setSearchQuery] = useState('')
  const [networkFilter, setNetworkFilter] = useState('all') // 'all' | 'authorized' | 'unknown'

  // Modals & Actions
  const [registerModal, setRegisterModal] = useState({ open: false, bssid: '', ssid: '', isMyNetwork: true, notes: '', securityType: '' })
  const [confirmModal, setConfirmModal] = useState({ open: false, action: null, device: null, reason: '', targetBssid: '', targetSsid: '' })

  // Role Permissions
  const canManageAll = currentUser?.role === 'ADMINISTRATOR'
  const canManageNetworks = ['ADMINISTRATOR', 'SECURITY_ANALYST'].includes(currentUser?.role)
  const canAllowDevice = ['ADMINISTRATOR', 'SECURITY_ANALYST'].includes(currentUser?.role)
  const canBlockDevice = currentUser?.role === 'ADMINISTRATOR'
  const canDisconnectDevice = currentUser?.role === 'ADMINISTRATOR'

  // Notification helper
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
        setPermissions([])
        sessionStorage.removeItem('aegis_admin_token')
        sessionStorage.removeItem('aegis_csrf_token')
        showNotification('Session expired or login required.', 'error')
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
            setPermissions(data.permissions || [])
          }
        } else {
          sessionStorage.removeItem('aegis_admin_token')
          sessionStorage.removeItem('aegis_csrf_token')
        }
      } catch {
        // Network or server offline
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
      setPermissions(data.permissions || [])
      sessionStorage.setItem('aegis_admin_token', data.token)
      if (data.csrf_token) {
        sessionStorage.setItem('aegis_csrf_token', data.csrf_token)
      }
      setLoginPassword('')
      showNotification(`Welcome back, ${data.user.full_name || data.user.username}!`, 'success')
    } catch (err) {
      setLoginError(err.message || 'Login failed.')
    } finally {
      setLoginLoading(false)
    }
  }

  // Handle Logout
  const handleLogout = async () => {
    try {
      await adminFetch('/auth/logout', { method: 'POST' }).catch(() => { })
    } finally {
      setAuthToken(null)
      setCurrentUser(null)
      setPermissions([])
      sessionStorage.removeItem('aegis_admin_token')
      sessionStorage.removeItem('aegis_csrf_token')
      showNotification('Logged out successfully.', 'info')
    }
  }

  // Load Overview Data
  const loadOverview = useCallback(async () => {
    try {
      const data = await adminFetch('/wifi/overview')
      if (data.ok) {
        setOverviewData(data)
      }
    } catch (err) {
      console.warn('Overview load error:', err.message)
    }
  }, [adminFetch])

  // Load Networks List
  const loadNetworks = useCallback(async () => {
    try {
      const data = await adminFetch('/wifi/networks')
      if (data.ok) {
        setNetworks(data.networks || [])
      }
    } catch (err) {
      console.warn('Networks load error:', err.message)
    }
  }, [adminFetch])

  // Load Connected Devices
  const loadDevices = useCallback(async () => {
    try {
      const data = await adminFetch('/wifi/devices')
      if (data.ok) {
        setDevicesData(data)
      }
    } catch (err) {
      console.warn('Devices load error:', err.message)
    }
  }, [adminFetch])

  // Load Activity Log
  const loadActivity = useCallback(async () => {
    try {
      const data = await adminFetch('/wifi/activity-log')
      if (data.ok) {
        setActivityData(data)
      }
    } catch (err) {
      console.warn('Activity log load error:', err.message)
    }
  }, [adminFetch])

  // Refresh All Data
  const refreshData = useCallback(async () => {
    if (!currentUser) return
    setRefreshing(true)
    try {
      await Promise.all([
        loadOverview(),
        loadNetworks(),
        loadDevices(),
        loadActivity(),
      ])
    } finally {
      setRefreshing(false)
    }
  }, [currentUser, loadOverview, loadNetworks, loadDevices, loadActivity])

  // Initial load when logged in
  useEffect(() => {
    if (currentUser) {
      refreshData()
    }
  }, [currentUser, refreshData])

  // Keep selected network in sync or default to first/monitored network
  useEffect(() => {
    if (!selectedNetwork && networks.length > 0) {
      const monitored = networks.find(n => n.is_monitored)
      setSelectedNetwork(monitored || networks[0])
    }
  }, [networks, selectedNetwork])

  // Network registration handler
  const handleRegisterNetwork = async e => {
    e?.preventDefault()
    if (!registerModal.bssid || !registerModal.ssid) {
      showNotification('BSSID and Network Name are required.', 'error')
      return
    }

    try {
      setLoading(true)
      const data = await adminFetch('/wifi/networks/register', {
        method: 'POST',
        body: JSON.stringify({
          bssid: registerModal.bssid.trim(),
          ssid: registerModal.ssid.trim(),
          is_my_network: registerModal.isMyNetwork,
          security_type: registerModal.securityType,
          notes: registerModal.notes,
        }),
      })

      if (data.ok) {
        showNotification(data.message || 'Network registered successfully.', 'success')
        setRegisterModal({ open: false, bssid: '', ssid: '', isMyNetwork: true, notes: '', securityType: '' })
        await loadNetworks()
        await loadOverview()
      }
    } catch (err) {
      showNotification(err.message, 'error')
    } finally {
      setLoading(false)
    }
  }

  // Network unregister handler
  const handleUnregisterNetwork = async bssid => {
    if (!canManageAll) {
      showNotification('Administrator privilege required to unregister networks.', 'error')
      return
    }

    try {
      setLoading(true)
      const data = await adminFetch('/wifi/networks/unregister', {
        method: 'POST',
        body: JSON.stringify({ bssid }),
      })

      if (data.ok) {
        showNotification(data.message || 'Network unregistered.', 'info')
        if (selectedNetwork?.bssid?.toUpperCase() === bssid.toUpperCase()) {
          setSelectedNetwork(null)
        }
        await loadNetworks()
        await loadOverview()
      }
    } catch (err) {
      showNotification(err.message, 'error')
    } finally {
      setLoading(false)
    }
  }

  // Set primary monitored network
  const handleSetMonitored = async bssid => {
    try {
      setLoading(true)
      const data = await adminFetch('/wifi/networks/set-monitored', {
        method: 'POST',
        body: JSON.stringify({ bssid }),
      })

      if (data.ok) {
        showNotification(data.message || 'Monitored network updated.', 'success')
        await loadNetworks()
        await loadOverview()
      }
    } catch (err) {
      showNotification(err.message, 'error')
    } finally {
      setLoading(false)
    }
  }

  // Allow device handler
  const handleAllowDevice = async (mac, deviceName = '', targetBssid = '') => {
    if (!canAllowDevice) {
      showNotification('Security Analyst or Administrator privilege required.', 'error')
      return
    }

    try {
      setLoading(true)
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
        await loadDevices()
        await loadActivity()
        await loadOverview()
      }
    } catch (err) {
      showNotification(err.message, 'error')
    } finally {
      setLoading(false)
    }
  }

  // Execute Block Device with confirmation
  const handleConfirmBlock = async () => {
    const { device, reason, targetBssid } = confirmModal
    if (!device) return

    try {
      setLoading(true)
      const data = await adminFetch('/wifi/devices/block', {
        method: 'POST',
        body: JSON.stringify({
          mac_address: device.mac_address,
          reason: reason || 'Administrator blocked device',
          target_bssid: targetBssid || device.network_bssid,
          confirmed: true,
        }),
      })

      if (data.ok) {
        showNotification(data.message || `Device ${device.mac_address} blocked.`, 'success')
      } else {
        showNotification(data.message || 'Block action failed.', 'error')
      }
      setConfirmModal({ open: false, action: null, device: null, reason: '', targetBssid: '', targetSsid: '' })
      await loadDevices()
      await loadActivity()
      await loadOverview()
    } catch (err) {
      showNotification(err.message, 'error')
    } finally {
      setLoading(false)
    }
  }

  // Execute Disconnect Device with confirmation
  const handleConfirmDisconnect = async () => {
    const { device, targetBssid } = confirmModal
    if (!device) return

    try {
      setLoading(true)
      const data = await adminFetch('/wifi/devices/disconnect', {
        method: 'POST',
        body: JSON.stringify({
          mac_address: device.mac_address,
          target_bssid: targetBssid || device.network_bssid,
          confirmed: true,
        }),
      })

      if (data.ok) {
        showNotification(data.message || `Device ${device.mac_address} disconnected.`, 'success')
      } else {
        showNotification(data.message || 'Disconnection failed.', 'error')
      }
      setConfirmModal({ open: false, action: null, device: null, reason: '', targetBssid: '', targetSsid: '' })
      await loadDevices()
      await loadActivity()
      await loadOverview()
    } catch (err) {
      showNotification(err.message, 'error')
    } finally {
      setLoading(false)
    }
  }

  // Select network and scroll smoothly to the details section
  const handleSelectNetwork = net => {
    setSelectedNetwork(net)
    const el = document.getElementById('network-details-section')
    if (el) {
      el.scrollIntoView({ behavior: 'smooth', block: 'start' })
    }
  }

  // Filtered Networks
  const filteredNetworks = useMemo(() => {
    return networks.filter(net => {
      // Filter by status
      if (networkFilter === 'authorized' && net.status === 'UNKNOWN') return false
      if (networkFilter === 'unknown' && net.status !== 'UNKNOWN') return false

      // Search query
      if (searchQuery.trim()) {
        const q = searchQuery.toLowerCase().trim()
        const matchesSsid = (net.ssid || '').toLowerCase().includes(q)
        const matchesBssid = (net.bssid || '').toLowerCase().includes(q)
        const matchesVendor = (net.vendor || '').toLowerCase().includes(q)
        return matchesSsid || matchesBssid || matchesVendor
      }

      return true
    })
  }, [networks, networkFilter, searchQuery])

  // Activity events (from activityData or overviewData)
  const activityEvents = useMemo(() => {
    return activityData?.events || overviewData?.recent_activity || []
  }, [activityData, overviewData])

  // Count metrics for summary cards
  const detectedNetworksCount = overviewData?.summary?.available_networks ?? networks.length
  const authorizedNetworksCount = overviewData?.summary?.authorized_networks ?? (overviewData?.summary?.my_networks ?? 0)
  const securityAlertsCount = overviewData?.summary?.security_alerts ?? 0
  const isRouterConfigured = Boolean(overviewData?.router_status?.configured)
  const connectedDevicesCount = isRouterConfigured ? (overviewData?.summary?.connected_devices ?? 0) : null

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
  // SECURITY GATEWAY LOGIN SCREEN (Unauthenticated)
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
            <p>Wi-Fi Network Administration & Device Access Control</p>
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
                'Sign In to Dashboard'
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
  // SINGLE CONTINUOUS INTEGRATED WI-FI ADMIN DASHBOARD VIEW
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
          <button className="toast-close" onClick={() => setNotification(null)}>
            <IconX />
          </button>
        </div>
      )}

      {/* 1. Header Panel */}
      <section className="panel admin-header-panel">
        <div className="admin-header-row">
          <div className="admin-header-titles">
            <h2 className="page-title">Wi-Fi Network Administration</h2>
            <p className="page-subtitle">
              Network monitoring, authorized network management, and infrastructure-side device access control
            </p>
          </div>

          <div className="admin-header-actions">
            <div className="operator-badge-wrap">
              <span className="operator-name">{currentUser.full_name || currentUser.username}</span>
              <span className={`operator-role-badge role-${currentUser.role.toLowerCase()}`}>
                {currentUser.role.replace('_', ' ')}
              </span>
              <button
                className="btn btn-secondary btn-sm"
                onClick={handleLogout}
                title="Sign out of administration session"
              >
                Log Out
              </button>
              <button
                className="btn btn-primary btn-sm admin-refresh-btn"
                onClick={refreshData}
                disabled={refreshing}
                title="Refresh dashboard data"
              >
                <IconRefresh />
                <span>{refreshing ? 'Refreshing...' : 'Refresh'}</span>
              </button>
            </div>
          </div>
        </div>
      </section>

      {/* 2. Top Summary Cards (4 Cards) */}
      <section className="admin-summary-cards" aria-label="Dashboard Summary">
        <div className="panel admin-card">
          <div className="admin-card-header">
            <span className="card-label">Networks Detected</span>
            <div className="card-icon-wrap icon-blue">
              <IconWifi size={15} />
            </div>
          </div>
          <div className="card-value">{detectedNetworksCount}</div>
          <div className="card-hint">Discovered by wireless scanner</div>
        </div>

        <div className="panel admin-card">
          <div className="admin-card-header">
            <span className="card-label">Authorized Networks</span>
            <div className="card-icon-wrap icon-green">
              <IconShield size={15} />
            </div>
          </div>
          <div className="card-value">{authorizedNetworksCount}</div>
          <div className="card-hint">Administrator-registered APs</div>
        </div>

        <div
          className={`panel admin-card ${typeof setActiveView === 'function' ? 'admin-card-clickable' : ''}`}
          onClick={() => navigateTo('Incidents')}
          title={typeof setActiveView === 'function' ? 'Click to view security incidents' : undefined}
        >
          <div className="admin-card-header">
            <span className="card-label">Security Alerts</span>
            <div className="card-icon-wrap icon-orange">
              <IconAlertTriangle size={15} />
            </div>
          </div>
          <div className="card-value">{securityAlertsCount}</div>
          <div className="card-hint">Recorded system security incidents</div>
        </div>

        <div className="panel admin-card">
          <div className="admin-card-header">
            <span className="card-label">Connected Devices</span>
            <div className="card-icon-wrap icon-teal">
              <IconCpu size={15} />
            </div>
          </div>
          <div className={`card-value ${!isRouterConfigured ? 'card-value-unavailable' : ''}`}>
            {isRouterConfigured ? connectedDevicesCount : 'Unavailable'}
          </div>
          <div className="card-hint">
            {isRouterConfigured ? 'Active authenticated clients' : 'Router integration required'}
          </div>
        </div>
      </section>

      {/* 3. Detected Wi-Fi Networks Section */}
      <section className="panel admin-section">
        <div className="admin-section-header">
          <div className="section-title-wrap">
            <h3 className="section-title">Detected Wi-Fi Networks</h3>
            <p className="section-subtitle">
              Networks discovered by wireless scanner cross-referenced with authorized inventory
            </p>
          </div>

          <div className="section-actions-wrap">
            {/* Search Box */}
            <div className="admin-search-box">
              <IconSearch />
              <input
                type="text"
                placeholder="Search SSID, BSSID, vendor..."
                value={searchQuery}
                onChange={e => setSearchQuery(e.target.value)}
              />
              {searchQuery && (
                <button className="search-clear-btn" onClick={() => setSearchQuery('')}>
                  <IconX />
                </button>
              )}
            </div>

            {/* Filter Tabs */}
            <div className="filter-chips">
              <button
                className={`filter-chip ${networkFilter === 'all' ? 'active' : ''}`}
                onClick={() => setNetworkFilter('all')}
              >
                All ({networks.length})
              </button>
              <button
                className={`filter-chip ${networkFilter === 'authorized' ? 'active' : ''}`}
                onClick={() => setNetworkFilter('authorized')}
              >
                Authorized ({networks.filter(n => n.status !== 'UNKNOWN').length})
              </button>
              <button
                className={`filter-chip ${networkFilter === 'unknown' ? 'active' : ''}`}
                onClick={() => setNetworkFilter('unknown')}
              >
                Unknown ({networks.filter(n => n.status === 'UNKNOWN').length})
              </button>
            </div>

            {/* Register Network Button */}
            {canManageNetworks && (
              <button
                className="btn btn-secondary btn-sm"
                onClick={() => setRegisterModal({ open: true, bssid: '', ssid: '', isMyNetwork: true, notes: '', securityType: '' })}
              >
                + Register Network
              </button>
            )}

            {/* Open WiFi Scan Page */}
            {typeof setActiveView === 'function' && (
              <button
                className="btn btn-secondary btn-sm"
                onClick={() => navigateTo('WiFi Scan')}
                title="Open WiFi Scan page"
              >
                Open WiFi Scan Page
              </button>
            )}
          </div>
        </div>

        {/* Networks Table or Empty State */}
        {networks.length === 0 ? (
          <div className="admin-empty-state">
            <div className="empty-icon">
              <IconWifi />
            </div>
            <h4>No Wi-Fi scan data currently available</h4>
            <p>
              The wireless scanner has not run or no access points were detected in the local airspace.
            </p>
            <div className="empty-actions">
              <button className="btn btn-primary btn-sm" onClick={refreshData} disabled={refreshing}>
                <IconRefresh />
                <span>{refreshing ? 'Refreshing...' : 'Refresh Scanner'}</span>
              </button>
              {typeof setActiveView === 'function' && (
                <button className="btn btn-secondary btn-sm" onClick={() => navigateTo('WiFi Scan')}>
                  Open WiFi Scan Page
                </button>
              )}
            </div>
          </div>
        ) : filteredNetworks.length === 0 ? (
          <div className="admin-empty-state">
            <p>No networks match the current filter or search criteria.</p>
            <button className="btn btn-secondary btn-sm" onClick={() => { setNetworkFilter('all'); setSearchQuery('') }}>
              Clear Filter
            </button>
          </div>
        ) : (
          <div className="admin-table-container">
            <table className="admin-table">
              <thead>
                <tr>
                  <th>SSID</th>
                  <th>BSSID</th>
                  <th>Signal Strength</th>
                  <th>Security</th>
                  <th>Authorization Status</th>
                  <th style={{ textAlign: 'right' }}>Actions</th>
                </tr>
              </thead>
              <tbody>
                {filteredNetworks.map(net => {
                  const isSelected = selectedNetwork?.bssid?.toUpperCase() === net.bssid?.toUpperCase()
                  const isAuthorized = net.status !== 'UNKNOWN'
                  const isMyNet = net.is_my_network || net.status === 'MY_NETWORK'

                  return (
                    <tr
                      key={net.bssid}
                      className={isSelected ? 'row-selected' : ''}
                      onClick={() => setSelectedNetwork(net)}
                    >
                      <td className="cell-ssid">
                        <div className="ssid-wrap">
                          <span className="ssid-name">{net.ssid || 'Hidden Network'}</span>
                          {net.is_monitored && (
                            <span className="badge badge-primary badge-xs">Monitored AP</span>
                          )}
                        </div>
                      </td>
                      <td className="cell-bssid">
                        <div className="bssid-wrap">
                          <span className="mono-text">{net.bssid}</span>
                          {net.vendor && net.vendor !== 'Unknown' && (
                            <span className="vendor-pill">{net.vendor}</span>
                          )}
                        </div>
                      </td>
                      <td className="cell-signal">
                        <div className="signal-indicator">
                          <span className="signal-dbm">{net.signal ? `${net.signal} dBm` : 'N/A'}</span>
                        </div>
                      </td>
                      <td className="cell-security">
                        <span className="security-tag">{net.security || 'Unknown'}</span>
                      </td>
                      <td className="cell-status">
                        {isMyNet ? (
                          <span className="badge badge-success">My Network</span>
                        ) : isAuthorized ? (
                          <span className="badge badge-info">Authorized</span>
                        ) : (
                          <span className="badge badge-warning">Unknown / Rogue</span>
                        )}
                      </td>
                      <td className="cell-actions" style={{ textAlign: 'right' }}>
                        <div className="action-buttons-inline">
                          <button
                            className={`btn btn-xs ${isSelected ? 'btn-primary' : 'btn-secondary'}`}
                            onClick={e => {
                              e.stopPropagation()
                              handleSelectNetwork(net)
                            }}
                            title="View detailed parameters and security observations"
                          >
                            View Details
                          </button>

                          {!isAuthorized && canManageNetworks && (
                            <button
                              className="btn btn-secondary btn-xs"
                              onClick={e => {
                                e.stopPropagation()
                                setRegisterModal({
                                  open: true,
                                  bssid: net.bssid,
                                  ssid: net.ssid || '',
                                  isMyNetwork: true,
                                  notes: `Discovered on Channel ${net.channel || ''}`,
                                  securityType: net.security || '',
                                })
                              }}
                              title="Authorize this network"
                            >
                              Authorize
                            </button>
                          )}

                          {isAuthorized && canManageAll && (
                            <button
                              className="btn btn-danger-outline btn-xs"
                              onClick={e => {
                                e.stopPropagation()
                                if (window.confirm(`Unregister network "${net.ssid}" (${net.bssid})?`)) {
                                  handleUnregisterNetwork(net.bssid)
                                }
                              }}
                              title="Remove authorization"
                            >
                              Remove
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

      {/* 4. Network Details / Security Overview Section */}
      <section className="panel admin-section" id="network-details-section">
        <div className="admin-section-header">
          <div className="section-title-wrap">
            <h3 className="section-title">Network Details & Security Overview</h3>
            <p className="section-subtitle">
              Detailed parameters, channel metrics, and security assessment for the selected network
            </p>
          </div>

          {selectedNetwork && typeof setActiveView === 'function' && (
            <div className="section-actions-wrap">
              <button
                className="btn btn-secondary btn-sm"
                onClick={() => navigateTo('Live Monitor')}
                title="Inspect in Live Monitor"
              >
                Live Monitor
              </button>
              <button
                className="btn btn-secondary btn-sm"
                onClick={() => navigateTo('ML Engine')}
                title="Inspect in ML Engine"
              >
                ML Engine
              </button>
              <button
                className="btn btn-secondary btn-sm"
                onClick={() => navigateTo('Network Recommendations')}
                title="View recommendations"
              >
                Recommendations
              </button>
            </div>
          )}
        </div>

        {selectedNetwork ? (
          <div className="network-details-container">
            {/* Network Hero Card */}
            <div className="net-hero-card">
              <div className="net-hero-main">
                <div className="net-hero-icon">
                  <IconWifi />
                </div>
                <div className="net-hero-info">
                  <h4>{selectedNetwork.ssid || 'Hidden Network'}</h4>
                  <div className="net-hero-sub">
                    <span className="mono-text">{selectedNetwork.bssid}</span>
                    {selectedNetwork.vendor && selectedNetwork.vendor !== 'Unknown' && (
                      <span className="vendor-pill">{selectedNetwork.vendor}</span>
                    )}
                  </div>
                </div>
                <div className="net-hero-badge">
                  {selectedNetwork.is_my_network || selectedNetwork.status === 'MY_NETWORK' ? (
                    <span className="badge badge-success">My Network</span>
                  ) : selectedNetwork.status === 'AUTHORIZED' ? (
                    <span className="badge badge-info">Authorized</span>
                  ) : (
                    <span className="badge badge-warning">Unknown / Rogue</span>
                  )}
                </div>
              </div>

              <div className="net-hero-actions">
                {selectedNetwork.status !== 'UNKNOWN' && !selectedNetwork.is_monitored && canManageAll && (
                  <button
                    className="btn btn-secondary btn-xs"
                    onClick={() => handleSetMonitored(selectedNetwork.bssid)}
                    disabled={loading}
                  >
                    Set as Primary Monitored AP
                  </button>
                )}
                {selectedNetwork.is_monitored && (
                  <span className="badge badge-primary">Primary Monitored Network</span>
                )}
              </div>
            </div>

            {/* Network Metric Specs Grid */}
            <div className="net-specs-grid">
              <div className="spec-item">
                <span className="spec-label">Signal Strength</span>
                <span className="spec-val">
                  {selectedNetwork.signal ? `${selectedNetwork.signal} dBm` : 'N/A'}
                </span>
              </div>
              <div className="spec-item">
                <span className="spec-label">Channel & Band</span>
                <span className="spec-val">
                  Channel {selectedNetwork.channel || 'Auto'}
                  {selectedNetwork.frequency ? ` (${selectedNetwork.frequency})` : ''}
                </span>
              </div>
              <div className="spec-item">
                <span className="spec-label">Security Protocol</span>
                <span className="spec-val">
                  {selectedNetwork.security || selectedNetwork.security_type || 'Unknown'}
                </span>
              </div>
              <div className="spec-item">
                <span className="spec-label">Authorization Status</span>
                <span className="spec-val">
                  {selectedNetwork.is_my_network || selectedNetwork.status === 'MY_NETWORK'
                    ? 'Authorized (My Network)'
                    : selectedNetwork.status === 'AUTHORIZED'
                    ? 'Authorized Access Point'
                    : 'Unregistered / Unknown'}
                </span>
              </div>
            </div>

            {/* Security Assessment & Observations */}
            <div className="net-security-assessment">
              <h4 className="assessment-title">Security Observations</h4>
              <div className="assessment-cards-grid">
                {/* Protocol Security Observation */}
                {(!selectedNetwork.security || selectedNetwork.security.toLowerCase().includes('open') || selectedNetwork.security.toLowerCase().includes('none')) ? (
                  <div className="assessment-card warn">
                    <IconAlertTriangle />
                    <div className="assessment-text">
                      <strong>Open / Unencrypted Network</strong>
                      <p>This network operates without 802.11 link-layer encryption. Transmitted frames are vulnerable to eavesdropping.</p>
                    </div>
                  </div>
                ) : selectedNetwork.security.toLowerCase().includes('wep') ? (
                  <div className="assessment-card warn">
                    <IconAlertTriangle />
                    <div className="assessment-text">
                      <strong>Legacy WEP Encryption</strong>
                      <p>WEP has known cryptographic vulnerabilities and should be upgraded to WPA2-AES or WPA3.</p>
                    </div>
                  </div>
                ) : (
                  <div className="assessment-card ok">
                    <IconCheck />
                    <div className="assessment-text">
                      <strong>Robust Encryption Standard</strong>
                      <p>Network protects over-the-air communication using {selectedNetwork.security}.</p>
                    </div>
                  </div>
                )}

                {/* Authorization Observation */}
                {selectedNetwork.status === 'UNKNOWN' ? (
                  <div className="assessment-card info">
                    <IconInfo />
                    <div className="assessment-text">
                      <strong>Unregistered Transmitter</strong>
                      <p>This BSSID is not in your registered inventory. If this belongs to your organization, click "Authorize Network".</p>
                    </div>
                  </div>
                ) : (
                  <div className="assessment-card ok">
                    <IconShield />
                    <div className="assessment-text">
                      <strong>Verified Organization AP</strong>
                      <p>Registered in administrator inventory as authorized network infrastructure.</p>
                    </div>
                  </div>
                )}
              </div>
            </div>
          </div>
        ) : (
          <div className="admin-empty-state">
            <div className="empty-icon">
              <IconInfo />
            </div>
            <h4>No Network Selected</h4>
            <p>
              Select a network from the Detected Networks table above to inspect its signal metrics, channel configuration, security posture, and security observations.
            </p>
            {networks.length > 0 && (
              <button
                className="btn btn-secondary btn-sm"
                onClick={() => setSelectedNetwork(networks[0])}
              >
                Inspect First Detected Network ({networks[0].ssid || networks[0].bssid})
              </button>
            )}
          </div>
        )}
      </section>

      {/* 5. Connected Devices Section */}
      <section className="panel admin-section">
        <div className="admin-section-header">
          <div className="section-title-wrap">
            <h3 className="section-title">Connected Devices</h3>
            <p className="section-subtitle">
              Live authenticated client monitoring on authorized access point
            </p>
          </div>
        </div>

        {!isRouterConfigured ? (
          <div className="admin-info-banner banner-warning">
            <div className="banner-icon">
              <IconAlertTriangle />
            </div>
            <div className="banner-content">
              <h4>Router integration is not configured. Live connected-device monitoring is unavailable.</h4>
              <p>
                Connected-client monitoring and infrastructure-side device access control (Allow, Block, Disconnect) require an active router or access-point management API (such as OpenWrt, MikroTik RouterOS, or UniFi). Passive Wi-Fi scanning cannot inspect internal AP association tables or inject frame-level disconnections.
              </p>
            </div>
          </div>
        ) : devicesData?.devices?.length > 0 ? (
          <div className="admin-table-container">
            <table className="admin-table">
              <thead>
                <tr>
                  <th>Device / Hostname</th>
                  <th>MAC Address</th>
                  <th>IP Address</th>
                  <th>Status</th>
                  <th style={{ textAlign: 'right' }}>Actions</th>
                </tr>
              </thead>
              <tbody>
                {devicesData.devices.map(dev => (
                  <tr key={dev.mac_address}>
                    <td><strong>{dev.hostname || dev.device_name || 'Unknown Device'}</strong></td>
                    <td className="mono-text">{dev.mac_address}</td>
                    <td className="mono-text">{dev.ip_address || 'DHCP Assigned'}</td>
                    <td>
                      <span className={`badge ${dev.status === 'BLOCKED' ? 'badge-danger' : dev.status === 'AUTHORIZED' ? 'badge-success' : 'badge-warning'}`}>
                        {dev.status}
                      </span>
                    </td>
                    <td style={{ textAlign: 'right' }}>
                      <div className="action-buttons-inline">
                        {dev.status !== 'AUTHORIZED' && canAllowDevice && (
                          <button
                            className="btn btn-secondary btn-xs"
                            onClick={() => handleAllowDevice(dev.mac_address, dev.hostname, dev.network_bssid)}
                          >
                            Allow
                          </button>
                        )}
                        {dev.status !== 'BLOCKED' && canBlockDevice && (
                          <button
                            className="btn btn-danger-outline btn-xs"
                            onClick={() => setConfirmModal({
                              open: true,
                              action: 'block',
                              device: dev,
                              reason: '',
                              targetBssid: dev.network_bssid,
                              targetSsid: dev.network_ssid,
                            })}
                          >
                            Block
                          </button>
                        )}
                        {canDisconnectDevice && (
                          <button
                            className="btn btn-secondary btn-xs"
                            onClick={() => setConfirmModal({
                              open: true,
                              action: 'disconnect',
                              device: dev,
                              reason: '',
                              targetBssid: dev.network_bssid,
                              targetSsid: dev.network_ssid,
                            })}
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
          <div className="admin-empty-state">
            <p>No active client devices currently connected to the monitored access point.</p>
          </div>
        )}
      </section>

      {/* 6. Recent Administrative Activity Section */}
      <section className="panel admin-section">
        <div className="admin-section-header">
          <div className="section-title-wrap">
            <h3 className="section-title">Recent Administrative Activity</h3>
            <p className="section-subtitle">
              Audit trail of administrative actions, network registrations, and router events
            </p>
          </div>
        </div>

        {activityEvents.length === 0 ? (
          <div className="admin-empty-state">
            <p>No administrative or router activity records logged yet.</p>
          </div>
        ) : (
          <div className="admin-table-container">
            <table className="admin-table">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Network / Device</th>
                  <th>Action</th>
                  <th>Result</th>
                </tr>
              </thead>
              <tbody>
                {activityEvents.map((evt, idx) => (
                  <tr key={evt.id || idx}>
                    <td className="mono-text">{formatDateTime(evt.timestamp)}</td>
                    <td>
                      <strong>{evt.target_ssid || evt.target_bssid || evt.target_mac || 'System'}</strong>
                    </td>
                    <td>
                      <span className="badge badge-info badge-xs">
                        {evt.event || evt.action || 'ADMIN_ACTION'}
                      </span>
                    </td>
                    <td>{evt.details || evt.result || 'Success'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Register Network Modal */}
      {registerModal.open && (
        <div className="admin-modal-overlay">
          <div className="admin-modal-card">
            <div className="admin-modal-header">
              <h4>Register Authorized Wi-Fi Network</h4>
              <button
                className="modal-close-btn"
                onClick={() => setRegisterModal({ open: false, bssid: '', ssid: '', isMyNetwork: true, notes: '', securityType: '' })}
              >
                <IconX />
              </button>
            </div>

            <form onSubmit={handleRegisterNetwork} className="admin-modal-form">
              <div className="form-group">
                <label>BSSID (MAC Address)</label>
                <input
                  type="text"
                  placeholder="e.g. 00:11:22:33:44:55"
                  value={registerModal.bssid}
                  onChange={e => setRegisterModal(prev => ({ ...prev, bssid: e.target.value }))}
                  required
                />
              </div>

              <div className="form-group">
                <label>Network Name (SSID)</label>
                <input
                  type="text"
                  placeholder="e.g. Corp_Secure_WiFi"
                  value={registerModal.ssid}
                  onChange={e => setRegisterModal(prev => ({ ...prev, ssid: e.target.value }))}
                  required
                />
              </div>

              <div className="form-group">
                <label>Security Standard</label>
                <input
                  type="text"
                  placeholder="e.g. WPA2-Enterprise or WPA3-Personal"
                  value={registerModal.securityType}
                  onChange={e => setRegisterModal(prev => ({ ...prev, securityType: e.target.value }))}
                />
              </div>

              <div className="form-group checkbox-group">
                <label>
                  <input
                    type="checkbox"
                    checked={registerModal.isMyNetwork}
                    onChange={e => setRegisterModal(prev => ({ ...prev, isMyNetwork: e.target.checked }))}
                  />
                  <span>Mark as Organization-Owned Network ("My Network")</span>
                </label>
              </div>

              <div className="form-group">
                <label>Notes / Operational Context</label>
                <textarea
                  rows={2}
                  placeholder="e.g. Main office 5GHz access point"
                  value={registerModal.notes}
                  onChange={e => setRegisterModal(prev => ({ ...prev, notes: e.target.value }))}
                />
              </div>

              <div className="modal-actions">
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  onClick={() => setRegisterModal({ open: false, bssid: '', ssid: '', isMyNetwork: true, notes: '', securityType: '' })}
                >
                  Cancel
                </button>
                <button type="submit" className="btn btn-primary btn-sm" disabled={loading}>
                  Save & Authorize
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Confirmation Modal for Block / Disconnect */}
      {confirmModal.open && (
        <div className="admin-modal-overlay">
          <div className="admin-modal-card">
            <div className="admin-modal-header">
              <h4>{confirmModal.action === 'block' ? 'Confirm Device Block' : 'Confirm Device Disconnect'}</h4>
              <button
                className="modal-close-btn"
                onClick={() => setConfirmModal({ open: false, action: null, device: null, reason: '', targetBssid: '', targetSsid: '' })}
              >
                <IconX />
              </button>
            </div>

            <div className="admin-modal-body">
              <p>
                Are you sure you want to {confirmModal.action} device <strong>{confirmModal.device?.mac_address}</strong> ({confirmModal.device?.hostname || 'Unknown Host'})?
              </p>
              <p className="modal-warning-sub">
                This command is executed via the physical router/AP API. No RF deauthentication frames or wireless interference are transmitted.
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

              <div className="modal-actions">
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  onClick={() => setConfirmModal({ open: false, action: null, device: null, reason: '', targetBssid: '', targetSsid: '' })}
                >
                  Cancel
                </button>
                <button
                  type="button"
                  className="btn btn-danger btn-sm"
                  onClick={confirmModal.action === 'block' ? handleConfirmBlock : handleConfirmDisconnect}
                  disabled={loading}
                >
                  Confirm {confirmModal.action === 'block' ? 'Block' : 'Disconnect'}
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
