;; Document Vault Contract
;; Securely stores legal documents with access controls and version management
;; Provides comprehensive document management for law firms

;; Error constants
(define-constant ERR-NOT-FOUND (err u100))
(define-constant ERR-UNAUTHORIZED (err u101))
(define-constant ERR-ALREADY-EXISTS (err u102))
(define-constant ERR-INVALID-DOCUMENT (err u103))
(define-constant ERR-INVALID-USER (err u104))
(define-constant ERR-ACCESS-DENIED (err u105))
(define-constant ERR-INVALID-VERSION (err u106))
(define-constant ERR-DOCUMENT-LOCKED (err u107))

;; Access level constants
(define-constant ACCESS-NONE u0)
(define-constant ACCESS-READ u1)
(define-constant ACCESS-WRITE u2)
(define-constant ACCESS-ADMIN u3)

;; User role constants
(define-constant ROLE-ATTORNEY u1)
(define-constant ROLE-PARALEGAL u2)
(define-constant ROLE-CLIENT u3)
(define-constant ROLE-ADMIN u4)

;; Data variables
(define-data-var next-document-id uint u1)
(define-data-var next-version-id uint u1)
(define-data-var contract-owner principal tx-sender)
(define-data-var total-documents uint u0)

;; Document metadata
(define-map documents
  { document-id: uint }
  {
    title: (string-ascii 200),
    document-type: (string-ascii 50),
    owner: principal,
    created-at: uint,
    updated-at: uint,
    case-number: (string-ascii 100),
    client: principal,
    attorney: principal,
    category: (string-ascii 50),
    is-confidential: bool,
    is-locked: bool,
    current-version: uint,
    total-versions: uint,
    file-hash: (string-ascii 64),
    file-size: uint,
    retention-date: uint
  }
)

;; Document versions
(define-map document-versions
  { version-id: uint }
  {
    document-id: uint,
    version-number: uint,
    created-by: principal,
    created-at: uint,
    changes-description: (string-ascii 500),
    file-hash: (string-ascii 64),
    file-size: uint,
    is-active: bool
  }
)

;; User management
(define-map users
  { user: principal }
  {
    name: (string-ascii 100),
    role: uint,
    firm-id: (string-ascii 50),
    email: (string-ascii 100),
    is-active: bool,
    registration-date: uint,
    last-access: uint,
    documents-created: uint,
    documents-accessed: uint
  }
)

;; Access control
(define-map document-access
  { document-id: uint, user: principal }
  {
    access-level: uint,
    granted-by: principal,
    granted-at: uint,
    expires-at: uint,
    is-active: bool
  }
)

;; Document workflow
(define-map document-workflow
  { workflow-id: uint }
  {
    document-id: uint,
    workflow-type: (string-ascii 50),
    current-step: uint,
    total-steps: uint,
    assigned-to: principal,
    due-date: uint,
    status: (string-ascii 20),
    created-by: principal,
    created-at: uint
  }
)

;; Audit log
(define-map audit-log
  { log-id: uint }
  {
    document-id: uint,
    user: principal,
    action: (string-ascii 50),
    timestamp: uint,
    ip-address: (string-ascii 45),
    details: (string-ascii 300)
  }
)

;; Legal cases
(define-map legal-cases
  { case-id: uint }
  {
    case-number: (string-ascii 100),
    case-title: (string-ascii 200),
    client: principal,
    lead-attorney: principal,
    case-type: (string-ascii 50),
    status: (string-ascii 20),
    created-at: uint,
    court-jurisdiction: (string-ascii 100),
    document-count: uint
  }
)

;; Counters
(define-data-var next-workflow-id uint u1)
(define-data-var next-log-id uint u1)
(define-data-var next-case-id uint u1)

;; Public function to register user
(define-public (register-user
  (name (string-ascii 100))
  (role uint)
  (firm-id (string-ascii 50))
  (email (string-ascii 100)))
  (let
    (
      (current-time stacks-block-height)
    )
    (asserts! (is-none (map-get? users { user: tx-sender })) ERR-ALREADY-EXISTS)
    (asserts! (and (>= role ROLE-ATTORNEY) (<= role ROLE-ADMIN)) ERR-INVALID-USER)
    (map-set users
      { user: tx-sender }
      {
        name: name,
        role: role,
        firm-id: firm-id,
        email: email,
        is-active: true,
        registration-date: current-time,
        last-access: current-time,
        documents-created: u0,
        documents-accessed: u0
      }
    )
    (ok true)
  )
)

;; Public function to create legal case
(define-public (create-legal-case
  (case-number (string-ascii 100))
  (case-title (string-ascii 200))
  (client principal)
  (case-type (string-ascii 50))
  (court-jurisdiction (string-ascii 100)))
  (let
    (
      (case-id (var-get next-case-id))
      (current-time stacks-block-height)
      (user (unwrap! (map-get? users { user: tx-sender }) ERR-INVALID-USER))
    )
    (asserts! (or (is-eq (get role user) ROLE-ATTORNEY) (is-eq (get role user) ROLE-ADMIN)) ERR-UNAUTHORIZED)
    (map-set legal-cases
      { case-id: case-id }
      {
        case-number: case-number,
        case-title: case-title,
        client: client,
        lead-attorney: tx-sender,
        case-type: case-type,
        status: "active",
        created-at: current-time,
        court-jurisdiction: court-jurisdiction,
        document-count: u0
      }
    )
    (var-set next-case-id (+ case-id u1))
    (ok case-id)
  )
)

;; Public function to store document
(define-public (store-document
  (title (string-ascii 200))
  (document-type (string-ascii 50))
  (case-number (string-ascii 100))
  (client principal)
  (attorney principal)
  (category (string-ascii 50))
  (is-confidential bool)
  (file-hash (string-ascii 64))
  (file-size uint)
  (retention-date uint))
  (let
    (
      (document-id (var-get next-document-id))
      (version-id (var-get next-version-id))
      (current-time stacks-block-height)
      (user (unwrap! (map-get? users { user: tx-sender }) ERR-INVALID-USER))
    )
    (asserts! (get is-active user) ERR-UNAUTHORIZED)
    (map-set documents
      { document-id: document-id }
      {
        title: title,
        document-type: document-type,
        owner: tx-sender,
        created-at: current-time,
        updated-at: current-time,
        case-number: case-number,
        client: client,
        attorney: attorney,
        category: category,
        is-confidential: is-confidential,
        is-locked: false,
        current-version: u1,
        total-versions: u1,
        file-hash: file-hash,
        file-size: file-size,
        retention-date: retention-date
      }
    )
    ;; Create initial version
    (map-set document-versions
      { version-id: version-id }
      {
        document-id: document-id,
        version-number: u1,
        created-by: tx-sender,
        created-at: current-time,
        changes-description: "Initial version",
        file-hash: file-hash,
        file-size: file-size,
        is-active: true
      }
    )
    ;; Grant full access to document owner
    (map-set document-access
      { document-id: document-id, user: tx-sender }
      {
        access-level: ACCESS-ADMIN,
        granted-by: tx-sender,
        granted-at: current-time,
        expires-at: u0,
        is-active: true
      }
    )
    ;; Update counters
    (var-set next-document-id (+ document-id u1))
    (var-set next-version-id (+ version-id u1))
    (var-set total-documents (+ (var-get total-documents) u1))
    ;; Update user stats
    (map-set users
      { user: tx-sender }
      (merge user { documents-created: (+ (get documents-created user) u1) })
    )
    (ok document-id)
  )
)

;; Public function to update document version
(define-public (update-document-version
  (document-id uint)
  (changes-description (string-ascii 500))
  (file-hash (string-ascii 64))
  (file-size uint))
  (let
    (
      (document (unwrap! (map-get? documents { document-id: document-id }) ERR-INVALID-DOCUMENT))
      (version-id (var-get next-version-id))
      (current-time stacks-block-height)
      (new-version (+ (get current-version document) u1))
      (access (unwrap! (map-get? document-access { document-id: document-id, user: tx-sender }) ERR-ACCESS-DENIED))
    )
    (asserts! (not (get is-locked document)) ERR-DOCUMENT-LOCKED)
    (asserts! (>= (get access-level access) ACCESS-WRITE) ERR-ACCESS-DENIED)
    (asserts! (get is-active access) ERR-ACCESS-DENIED)
    ;; Update document
    (map-set documents
      { document-id: document-id }
      (merge document {
        updated-at: current-time,
        current-version: new-version,
        total-versions: (+ (get total-versions document) u1),
        file-hash: file-hash,
        file-size: file-size
      })
    )
    ;; Create new version
    (map-set document-versions
      { version-id: version-id }
      {
        document-id: document-id,
        version-number: new-version,
        created-by: tx-sender,
        created-at: current-time,
        changes-description: changes-description,
        file-hash: file-hash,
        file-size: file-size,
        is-active: true
      }
    )
    (var-set next-version-id (+ version-id u1))
    (ok version-id)
  )
)

;; Public function to grant document access
(define-public (grant-document-access
  (document-id uint)
  (user principal)
  (access-level uint)
  (expires-at uint))
  (let
    (
      (document (unwrap! (map-get? documents { document-id: document-id }) ERR-INVALID-DOCUMENT))
      (granter-access (unwrap! (map-get? document-access { document-id: document-id, user: tx-sender }) ERR-ACCESS-DENIED))
      (current-time stacks-block-height)
    )
    (asserts! (>= (get access-level granter-access) ACCESS-ADMIN) ERR-UNAUTHORIZED)
    (asserts! (and (>= access-level ACCESS-READ) (<= access-level ACCESS-ADMIN)) ERR-INVALID-USER)
    (map-set document-access
      { document-id: document-id, user: user }
      {
        access-level: access-level,
        granted-by: tx-sender,
        granted-at: current-time,
        expires-at: expires-at,
        is-active: true
      }
    )
    (ok true)
  )
)

;; Public function to revoke document access
(define-public (revoke-document-access
  (document-id uint)
  (user principal))
  (let
    (
      (document (unwrap! (map-get? documents { document-id: document-id }) ERR-INVALID-DOCUMENT))
      (granter-access (unwrap! (map-get? document-access { document-id: document-id, user: tx-sender }) ERR-ACCESS-DENIED))
      (target-access (unwrap! (map-get? document-access { document-id: document-id, user: user }) ERR-NOT-FOUND))
    )
    (asserts! (>= (get access-level granter-access) ACCESS-ADMIN) ERR-UNAUTHORIZED)
    (map-set document-access
      { document-id: document-id, user: user }
      (merge target-access { is-active: false })
    )
    (ok true)
  )
)

;; Public function to create workflow
(define-public (create-workflow
  (document-id uint)
  (workflow-type (string-ascii 50))
  (total-steps uint)
  (assigned-to principal)
  (due-date uint))
  (let
    (
      (workflow-id (var-get next-workflow-id))
      (current-time stacks-block-height)
      (document (unwrap! (map-get? documents { document-id: document-id }) ERR-INVALID-DOCUMENT))
      (access (unwrap! (map-get? document-access { document-id: document-id, user: tx-sender }) ERR-ACCESS-DENIED))
    )
    (asserts! (>= (get access-level access) ACCESS-WRITE) ERR-ACCESS-DENIED)
    (map-set document-workflow
      { workflow-id: workflow-id }
      {
        document-id: document-id,
        workflow-type: workflow-type,
        current-step: u1,
        total-steps: total-steps,
        assigned-to: assigned-to,
        due-date: due-date,
        status: "active",
        created-by: tx-sender,
        created-at: current-time
      }
    )
    (var-set next-workflow-id (+ workflow-id u1))
    (ok workflow-id)
  )
)

;; Public function to lock document
(define-public (lock-document (document-id uint))
  (let
    (
      (document (unwrap! (map-get? documents { document-id: document-id }) ERR-INVALID-DOCUMENT))
      (access (unwrap! (map-get? document-access { document-id: document-id, user: tx-sender }) ERR-ACCESS-DENIED))
    )
    (asserts! (>= (get access-level access) ACCESS-ADMIN) ERR-UNAUTHORIZED)
    (map-set documents
      { document-id: document-id }
      (merge document { is-locked: true })
    )
    (ok true)
  )
)

;; Read-only function to get document
(define-read-only (get-document (document-id uint))
  (let
    (
      (document (unwrap! (map-get? documents { document-id: document-id }) ERR-INVALID-DOCUMENT))
      (access (map-get? document-access { document-id: document-id, user: tx-sender }))
    )
    (if (is-some access)
      (if (and (get is-active (unwrap-panic access)) (>= (get access-level (unwrap-panic access)) ACCESS-READ))
        (ok document)
        ERR-ACCESS-DENIED
      )
      (if (is-eq tx-sender (get owner document))
        (ok document)
        ERR-ACCESS-DENIED
      )
    )
  )
)

;; Read-only function to get document version
(define-read-only (get-document-version (version-id uint))
  (map-get? document-versions { version-id: version-id })
)

;; Read-only function to get user info
(define-read-only (get-user (user principal))
  (map-get? users { user: user })
)

;; Read-only function to get legal case
(define-read-only (get-legal-case (case-id uint))
  (map-get? legal-cases { case-id: case-id })
)

;; Read-only function to get workflow
(define-read-only (get-workflow (workflow-id uint))
  (map-get? document-workflow { workflow-id: workflow-id })
)

;; Read-only function to check document access
(define-read-only (check-document-access (document-id uint) (user principal))
  (let
    (
      (access (map-get? document-access { document-id: document-id, user: user }))
    )
    (if (is-some access)
      (ok (and (get is-active (unwrap-panic access)) (> (get access-level (unwrap-panic access)) ACCESS-NONE)))
      (ok false)
    )
  )
)

;; Read-only function to get total documents
(define-read-only (get-total-documents)
  (ok (var-get total-documents))
)

;; Read-only function to get next document ID
(define-read-only (get-next-document-id)
  (ok (var-get next-document-id))
)

;; Read-only function to get contract owner
(define-read-only (get-contract-owner)
  (ok (var-get contract-owner))
)
