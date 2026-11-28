import React, { useState } from 'react'
import { createPortal } from 'react-dom'
import {
  formatValue,
  formatDateTime,
  getSeverityBadgeClass,
  getCategoryBadgeClass,
} from '../utils/helpers'
import { IconX, IconCopy, IconCheck, IconChevronDown, IconChevronRight } from './Icons'

const formatEpochOrDate = (value) => {
  if (value === undefined || value === null || value === '') {
    return 'N/A'
  }
  const num = Number(value)
  if (Number.isFinite(num) && typeof value !== 'boolean') {
    const ms = num < 1e12 ? num * 1000 : num
    const d = new Date(ms)
    if (!Number.isNaN(d.getTime())) {
      return d.toLocaleString()
    }
  }
  return formatDateTime(value)
}

const formatFeatureNumber = (val) => {
  if (val === undefined || val === null) return 'N/A'
  const num = Number(val)
  if (!Number.isFinite(num)) return String(val)
  return Number.isInteger(num) ? String(num) : num.toFixed(4).replace(/\.?0+$/, '')
}

export const IncidentDrawer = ({
  selectedIncident,
  setSelectedIncident,
  incidentCopyStatus,
  handleCopyIncidentJson,
  incidentJsonExpanded,
  setIncidentJsonExpanded,
  handleUpdateIncidentStatus,
  statusUpdating = false,
  statusUpdateError = null,
  setActiveView,
  setMlEngineTab,
}) => {
  const [expandedFeaturesIncidentId, setExpandedFeaturesIncidentId] = useState(null)

  if (!selectedIncident || typeof document === 'undefined') {
    return null
  }

  const featuresExpanded = expandedFeaturesIncidentId === selectedIncident.id
  const toggleFeaturesExpanded = () => {
    setExpandedFeaturesIncidentId((prev) =>
      prev === selectedIncident.id ? null : selectedIncident.id
    )
  }

  const attackProb = Number(selectedIncident.attack_probability)
  const normProb = Number(selectedIncident.normal_probability)
  const featureEntries =
    selectedIncident.features &&
    typeof selectedIncident.features === 'object' &&
    !Array.isArray(selectedIncident.features)
      ? Object.entries(selectedIncident.features)
      : []

  const hasForensicMetadata = Boolean(
    selectedIncident.attack_category ||
      selectedIncident.observed_bssid ||
      selectedIncident.observed_ssid ||
      selectedIncident.observed_source_mac ||
      selectedIncident.observed_destination_mac ||
      selectedIncident.observed_channel ||
      selectedIncident.attribution_note ||
      selectedIncident.evidence_metadata
  )
  const evidenceMeta = selectedIncident.evidence_metadata || null

  return createPortal(
    <div
      className="incident-drawer-backdrop"
      onClick={() => {
        setSelectedIncident(null)
        setIncidentJsonExpanded(false)
      }}
    >
      <div
        className="incident-drawer"
        onClick={(e) => e.stopPropagation()}
        role="dialog"
        aria-modal="true"
        aria-label="Incident Details"
      >
        <div className="incident-drawer-header">
          <div className="drawer-title-group">
            <span className="drawer-pill">INCIDENT FORENSICS</span>
            <h3>Incident #{formatValue(selectedIncident.id)}</h3>
          </div>
          <button
            type="button"
            className="modal-close-button"
            onClick={() => {
              setSelectedIncident(null)
              setIncidentJsonExpanded(false)
            }}
            aria-label="Close details"
          >
            <IconX size={18} />
          </button>
        </div>

        <div className="incident-drawer-body">
          {/* Verdict Card */}
          <div className="drawer-verdict-card">
            <div className="drawer-verdict-header">
              <span className="badge badge-detection badge-lg">
                {formatValue(selectedIncident.label ?? selectedIncident.prediction)}
              </span>
              {selectedIncident.attack_category && (
                <span className={getCategoryBadgeClass(selectedIncident.attack_category)}>
                  {selectedIncident.attack_category}
                </span>
              )}
              <span className={getSeverityBadgeClass(selectedIncident.severity)}>
                {formatValue(selectedIncident.severity)} Severity
              </span>
              <div className="drawer-status-select-wrap">
                <label htmlFor="drawer-incident-status" className="drawer-status-label">
                  Status:
                </label>
                <select
                  id="drawer-incident-status"
                  className="drawer-status-select"
                  value={selectedIncident.status || 'New'}
                  disabled={statusUpdating}
                  onChange={(e) => handleUpdateIncidentStatus(selectedIncident.id, e.target.value)}
                  aria-label="Incident status selector"
                >
                  <option value="New">New</option>
                  <option value="Investigating">Investigating</option>
                  <option value="Resolved">Resolved</option>
                </select>
                {statusUpdating && (
                  <span className="drawer-status-indicator" title="Persisting status update...">
                    Saving...
                  </span>
                )}
              </div>
            </div>

            {statusUpdateError && (
              <div className="drawer-status-error-banner" role="alert">
                <span>⚠ {statusUpdateError}</span>
              </div>
            )}

            <div className="drawer-prob-bar">
              <div className="drawer-prob-labels">
                <span>Attack Probability</span>
                <strong>
                  {Number.isFinite(attackProb) ? `${(attackProb * 100).toFixed(1)}%` : '--'}
                </strong>
              </div>
              <div className="mini-meter-track">
                <div
                  className="mini-meter-fill"
                  style={{
                    width: `${Math.min(100, Math.max(0, (attackProb || 0) * 100))}%`,
                    backgroundColor:
                      attackProb > 0.7 ? 'var(--danger)' : attackProb > 0.4 ? 'var(--warning)' : 'var(--success)',
                  }}
                />
              </div>
            </div>
          </div>

          {/* Evidence Grid */}
          <div className="drawer-section">
            <h4>Telemetry &amp; Window Evidence</h4>
            <div className="drawer-metrics-grid">
              <div className="drawer-metric-item">
                <span className="drawer-metric-label">Logged At</span>
                <strong className="drawer-metric-val">{formatDateTime(selectedIncident.created_at)}</strong>
              </div>
              <div className="drawer-metric-item">
                <span className="drawer-metric-label">Prediction</span>
                <strong className="drawer-metric-val">
                  {selectedIncident.prediction !== undefined && selectedIncident.prediction !== null
                    ? `${selectedIncident.label || 'Attack'} (Class ${selectedIncident.prediction})`
                    : 'N/A'}
                </strong>
              </div>
              <div className="drawer-metric-item">
                <span className="drawer-metric-label">Window Start</span>
                <strong className="drawer-metric-val">{formatEpochOrDate(selectedIncident.window_start)}</strong>
              </div>
              <div className="drawer-metric-item">
                <span className="drawer-metric-label">Window End</span>
                <strong className="drawer-metric-val">{formatEpochOrDate(selectedIncident.window_end)}</strong>
              </div>
              <div className="drawer-metric-item">
                <span className="drawer-metric-label">Total Packets</span>
                <strong className="drawer-metric-val">{formatValue(selectedIncident.total_packets)}</strong>
              </div>
              <div className="drawer-metric-item">
                <span className="drawer-metric-label">Features Evaluated</span>
                <strong className="drawer-metric-val">{formatValue(selectedIncident.feature_count ?? 31)} AWID3</strong>
              </div>
              <div className="drawer-metric-item">
                <span className="drawer-metric-label">Attack Probability</span>
                <strong className="drawer-metric-val">
                  {Number.isFinite(attackProb) ? `${(attackProb * 100).toFixed(1)}%` : 'N/A'}
                </strong>
              </div>
              <div className="drawer-metric-item">
                <span className="drawer-metric-label">Normal Probability</span>
                <strong className="drawer-metric-val">
                  {Number.isFinite(normProb) ? `${(normProb * 100).toFixed(1)}%` : 'N/A'}
                </strong>
              </div>
            </div>
          </div>

          {/* Observed Network & Attribution Context */}
          <div className="drawer-section">
            <h4>Observed Network &amp; Packet Metadata</h4>
            {hasForensicMetadata ? (
              <>
                <div className="drawer-metrics-grid">
                  <div className="drawer-metric-item">
                    <span className="drawer-metric-label">Attack Category</span>
                    <strong className="drawer-metric-val">
                      {selectedIncident.attack_category || 'ML-detected anomaly'}
                    </strong>
                  </div>
                  <div className="drawer-metric-item">
                    <span className="drawer-metric-label">Observed SSID</span>
                    <strong className="drawer-metric-val">
                      {selectedIncident.observed_ssid || 'N/A'}
                    </strong>
                  </div>
                  <div className="drawer-metric-item">
                    <span className="drawer-metric-label">Observed BSSID</span>
                    <strong className="drawer-metric-val mono-val">
                      {selectedIncident.observed_bssid || 'N/A'}
                    </strong>
                  </div>
                  <div className="drawer-metric-item">
                    <span className="drawer-metric-label">Observed Channel</span>
                    <strong className="drawer-metric-val">
                      {selectedIncident.observed_channel || 'N/A'}
                    </strong>
                  </div>
                  <div className="drawer-metric-item">
                    <span className="drawer-metric-label">Observed Source MAC</span>
                    <strong className="drawer-metric-val mono-val">
                      {selectedIncident.observed_source_mac || 'N/A'}
                    </strong>
                  </div>
                  <div className="drawer-metric-item">
                    <span className="drawer-metric-label">Observed Destination MAC</span>
                    <strong className="drawer-metric-val mono-val">
                      {selectedIncident.observed_destination_mac || 'N/A'}
                    </strong>
                  </div>
                </div>

                {selectedIncident.attribution_note && (
                  <div
                    className="drawer-json-collapsed-box"
                    style={{ marginTop: '10px', cursor: 'default' }}
                  >
                    <span className="drawer-json-collapsed-text">
                      <strong>Attribution Scope:</strong> {selectedIncident.attribution_note}
                    </span>
                  </div>
                )}

                {evidenceMeta?.is_ambiguous && (
                  <div className="features-preview-box" style={{ marginTop: '10px' }}>
                    <p className="features-box-intro" style={{ margin: 0 }}>
                      <strong>Observed Entities in Ambiguous Window (Top Bounded Counts):</strong>
                    </p>
                    <div style={{ fontSize: '12px', display: 'grid', gap: '4px' }}>
                      {evidenceMeta.observed_bssids?.length > 0 && (
                        <div>
                          <strong>BSSIDs ({evidenceMeta.unique_counts?.bssids ?? evidenceMeta.observed_bssids.length}):</strong>{' '}
                          <span className="mono-val">
                            {evidenceMeta.observed_bssids.map((item) => `${item.value} (${item.packet_count})`).join(', ')}
                          </span>
                        </div>
                      )}
                      {evidenceMeta.observed_ssids?.length > 0 && (
                        <div>
                          <strong>SSIDs ({evidenceMeta.unique_counts?.ssids ?? evidenceMeta.observed_ssids.length}):</strong>{' '}
                          {evidenceMeta.observed_ssids.map((item) => `${item.value} (${item.packet_count})`).join(', ')}
                        </div>
                      )}
                      {evidenceMeta.observed_source_macs?.length > 0 && (
                        <div>
                          <strong>Source MACs ({evidenceMeta.unique_counts?.source_macs ?? evidenceMeta.observed_source_macs.length}):</strong>{' '}
                          <span className="mono-val">
                            {evidenceMeta.observed_source_macs.map((item) => `${item.value} (${item.packet_count})`).join(', ')}
                          </span>
                        </div>
                      )}
                      {evidenceMeta.observed_channels?.length > 0 && (
                        <div>
                          <strong>Channels ({evidenceMeta.unique_counts?.channels ?? evidenceMeta.observed_channels.length}):</strong>{' '}
                          {evidenceMeta.observed_channels.map((item) => `Ch ${item.value} (${item.packet_count})`).join(', ')}
                        </div>
                      )}
                    </div>
                  </div>
                )}
              </>
            ) : (
              <div className="drawer-json-collapsed-box" style={{ cursor: 'default' }}>
                <span className="drawer-json-collapsed-text">
                  N/A — Legacy incident record. Network and packet attribution metadata were not captured when this incident was saved.
                </span>
              </div>
            )}
          </div>

          {/* Readable 31-Feature Evidence */}
          <div className="drawer-section">
            <div className="drawer-section-header">
              <div>
                <h4>31-Feature Vector Evidence</h4>
                <span className="drawer-json-note">
                  {featureEntries.length > 0
                    ? `${featureEntries.length} AWID3 window features preserved`
                    : 'Not recorded (legacy incident)'}
                </span>
              </div>
              {featureEntries.length > 0 && (
                <div className="drawer-json-actions">
                  <button
                    type="button"
                    className="drawer-json-toggle-btn"
                    onClick={toggleFeaturesExpanded}
                    aria-expanded={featuresExpanded}
                  >
                    {featuresExpanded ? (
                      <>
                        <IconChevronDown size={13} /> Hide 31 Features
                      </>
                    ) : (
                      <>
                        <IconChevronRight size={13} /> View 31 Features
                      </>
                    )}
                  </button>
                </div>
              )}
            </div>

            {featureEntries.length === 0 ? (
              <div className="drawer-json-collapsed-box" style={{ cursor: 'default' }}>
                <span className="drawer-json-collapsed-text">
                  31-feature evidence is unavailable for this legacy incident record.
                </span>
              </div>
            ) : featuresExpanded ? (
              <div className="features-preview-box">
                <p className="features-box-intro">
                  Exact 31 canonical AWID3 features evaluated by the Random Forest classifier for this detection window:
                </p>
                <div className="feature-schema-grid">
                  {featureEntries.map(([featName, featVal], idx) => (
                    <div className="schema-chip" key={featName}>
                      <span className="chip-idx">#{idx + 1}</span>
                      <span className="chip-name">{featName}:</span>
                      <strong className="chip-val">{formatFeatureNumber(featVal)}</strong>
                    </div>
                  ))}
                </div>
              </div>
            ) : (
              <div
                className="drawer-json-collapsed-box"
                onClick={toggleFeaturesExpanded}
                role="button"
                tabIndex={0}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault()
                    toggleFeaturesExpanded()
                  }
                }}
              >
                <span className="drawer-json-collapsed-text">
                  {featureEntries.length} canonical AWID3 feature values preserved. Click to inspect all feature values.
                </span>
                <span className="drawer-json-collapsed-link">View 31 Features</span>
              </div>
            )}
          </div>

          {/* Raw Forensic Evidence */}
          <div className="drawer-section">
            <div className="drawer-section-header">
              <div>
                <h4>Raw Forensic Artifact</h4>
                <span className="drawer-json-note">Canonical Store Data</span>
              </div>
              <div className="drawer-json-actions">
                <button
                  type="button"
                  className={`drawer-json-copy-btn ${incidentCopyStatus === 'error' ? 'copy-error' : ''}`}
                  onClick={() => handleCopyIncidentJson(selectedIncident)}
                  title="Copy formatted JSON to clipboard"
                >
                  {incidentCopyStatus === 'success' ? (
                    <>
                      <IconCheck size={14} /> Copied
                    </>
                  ) : (
                    <>
                      <IconCopy size={14} /> Copy JSON
                    </>
                  )}
                </button>
                <button
                  type="button"
                  className="drawer-json-toggle-btn"
                  onClick={() => setIncidentJsonExpanded(!incidentJsonExpanded)}
                  aria-expanded={incidentJsonExpanded}
                >
                  {incidentJsonExpanded ? '▲ Collapse JSON' : '▼ Expand JSON'}
                </button>
              </div>
            </div>

            {incidentJsonExpanded ? (
              <pre className="drawer-json-viewer">
                <code>{JSON.stringify(selectedIncident, null, 2)}</code>
              </pre>
            ) : (
              <div
                className="drawer-json-collapsed-box"
                onClick={() => setIncidentJsonExpanded(true)}
                role="button"
                tabIndex={0}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault()
                    setIncidentJsonExpanded(true)
                  }
                }}
              >
                <span className="drawer-json-collapsed-text">
                  Raw 31-feature forensic JSON artifact is collapsed ({JSON.stringify(selectedIncident).length} bytes). Click to expand.
                </span>
                <span className="drawer-json-collapsed-link">Expand JSON</span>
              </div>
            )}
          </div>
        </div>

        <div className="incident-drawer-footer">
          <button
            type="button"
            className="btn btn-secondary"
            onClick={() => handleCopyIncidentJson(selectedIncident)}
          >
            {incidentCopyStatus === 'success' ? '✓ Copied' : 'Copy Forensic JSON'}
          </button>
          <button
            type="button"
            className="btn btn-secondary"
            onClick={() => {
              setSelectedIncident(null)
              setIncidentJsonExpanded(false)
              setActiveView('ML Engine')
              setMlEngineTab('live')
            }}
          >
            Inspect ML Engine &rarr;
          </button>
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => {
              setSelectedIncident(null)
              setIncidentJsonExpanded(false)
            }}
          >
            Close
          </button>
        </div>
      </div>
    </div>,
    document.body
  )
}
