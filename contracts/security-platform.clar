;; Entertainment Cybersecurity Platform
;; Threat assessment, protection implementation, incident response, and compliance management

(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u100))
(define-constant err-not-found (err u101))
(define-constant err-unauthorized (err u102))
(define-constant err-invalid-status (err u103))

(define-map security-clients
  { client-id: uint }
  {
    firm: principal,
    organization-name: (string-ascii 100),
    threat-level: (string-ascii 20),
    compliance-status: (string-ascii 20),
    protection-tier: uint,
    registered-at: uint
  }
)

(define-map threat-assessments
  { client-id: uint, assessment-id: uint }
  {
    assessor: principal,
    threat-type: (string-ascii 50),
    severity-level: uint,
    vulnerabilities: (string-ascii 200),
    recommendations: (string-ascii 250),
    assessed-at: uint
  }
)

(define-map security-incidents
  { incident-id: uint }
  {
    client-id: uint,
    responder: principal,
    incident-type: (string-ascii 50),
    severity: uint,
    status: (string-ascii 20),
    resolution-notes: (string-ascii 300),
    reported-at: uint
  }
)

(define-data-var client-nonce uint u0)
(define-data-var assessment-nonce uint u0)
(define-data-var incident-nonce uint u0)

(define-public (register-client (organization-name (string-ascii 100)) (threat-level (string-ascii 20)) (protection-tier uint))
  (let
    (
      (client-id (var-get client-nonce))
    )
    (asserts! (<= protection-tier u5) (err u104))
    (map-set security-clients
      { client-id: client-id }
      {
        firm: tx-sender,
        organization-name: organization-name,
        threat-level: threat-level,
        compliance-status: "pending",
        protection-tier: protection-tier,
        registered-at: stacks-block-height
      }
    )
    (var-set client-nonce (+ client-id u1))
    (ok client-id)
  )
)

(define-public (submit-threat-assessment (client-id uint) (threat-type (string-ascii 50)) (severity-level uint) (vulnerabilities (string-ascii 200)) (recommendations (string-ascii 250)))
  (let
    (
      (assessment-id (var-get assessment-nonce))
      (client (unwrap! (map-get? security-clients { client-id: client-id }) err-not-found))
    )
    (asserts! (<= severity-level u10) (err u105))
    (map-set threat-assessments
      { client-id: client-id, assessment-id: assessment-id }
      {
        assessor: tx-sender,
        threat-type: threat-type,
        severity-level: severity-level,
        vulnerabilities: vulnerabilities,
        recommendations: recommendations,
        assessed-at: stacks-block-height
      }
    )
    (var-set assessment-nonce (+ assessment-id u1))
    (ok assessment-id)
  )
)

(define-public (report-incident (client-id uint) (incident-type (string-ascii 50)) (severity uint) (resolution-notes (string-ascii 300)))
  (let
    (
      (incident-id (var-get incident-nonce))
      (client (unwrap! (map-get? security-clients { client-id: client-id }) err-not-found))
    )
    (asserts! (<= severity u10) (err u106))
    (map-set security-incidents
      { incident-id: incident-id }
      {
        client-id: client-id,
        responder: tx-sender,
        incident-type: incident-type,
        severity: severity,
        status: "active",
        resolution-notes: resolution-notes,
        reported-at: stacks-block-height
      }
    )
    (var-set incident-nonce (+ incident-id u1))
    (ok incident-id)
  )
)

(define-public (update-compliance-status (client-id uint) (new-status (string-ascii 20)))
  (let
    (
      (client (unwrap! (map-get? security-clients { client-id: client-id }) err-not-found))
    )
    (asserts! (is-eq tx-sender (get firm client)) err-unauthorized)
    (map-set security-clients
      { client-id: client-id }
      (merge client { compliance-status: new-status })
    )
    (ok true)
  )
)

(define-public (resolve-incident (incident-id uint) (new-status (string-ascii 20)))
  (let
    (
      (incident (unwrap! (map-get? security-incidents { incident-id: incident-id }) err-not-found))
    )
    (asserts! (is-eq tx-sender (get responder incident)) err-unauthorized)
    (map-set security-incidents
      { incident-id: incident-id }
      (merge incident { status: new-status })
    )
    (ok true)
  )
)

(define-read-only (get-client (client-id uint))
  (ok (map-get? security-clients { client-id: client-id }))
)

(define-read-only (get-threat-assessment (client-id uint) (assessment-id uint))
  (ok (map-get? threat-assessments { client-id: client-id, assessment-id: assessment-id }))
)

(define-read-only (get-incident (incident-id uint))
  (ok (map-get? security-incidents { incident-id: incident-id }))
)

(define-read-only (get-client-count)
  (ok (var-get client-nonce))
)
