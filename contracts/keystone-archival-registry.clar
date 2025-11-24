;; Keystone-Repository-Lattice

;; Deployment authority identifier
(define-constant CONTRACT_DEPLOYER tx-sender)

;; Error response constants for operation failures
(define-constant ERR_ENTRY_NOT_FOUND (err u301))
(define-constant ERR_ENTRY_DUPLICATE (err u302))
(define-constant ERR_NAME_INVALID (err u303))
(define-constant ERR_VALUE_OUT_OF_RANGE (err u304))
(define-constant ERR_ACCESS_DENIED (err u305))
(define-constant ERR_ZONE_INVALID (err u306))
(define-constant ERR_OPERATION_DENIED (err u307))
(define-constant ERR_PRIVILEGE_MISSING (err u308))
(define-constant ERR_VERIFICATION_FAILED (err u309))
(define-constant ERR_ADDRESS_INVALID (err u310))
(define-constant ERR_MONITOR_EXISTS (err u311))
(define-constant ERR_MONITOR_MISSING (err u312))

;; Incrementing identifier for entry tracking
(define-data-var entry-counter uint u0)

;; Access control mapping for entry privileges
(define-map privilege-registry
  { entry-identifier: uint, requester-address: principal }
  { 
    access-granted: bool,
    authorized-by: principal,
    authorization-block: uint
  }
)

;; Monitor registry for tracking user interests
(define-map monitor-registry
  { monitor-address: principal, monitored-entry: uint }
  {
    monitoring-started: uint,
    monitoring-refreshed: uint
  }
)

;; Primary data repository for archival entries
(define-map archival-entries
  { entry-identifier: uint }
  {
    name-field: (string-ascii 64),
    owner-address: principal,
    quantity-field: uint,
    genesis-block: uint,
    zone-field: (string-ascii 32),
    details-field: (string-ascii 128),
    category-list: (list 10 (string-ascii 32))
  }
)

;; Public operation to confirm entry integrity
(define-public (confirm-entry-integrity (entry-num uint))
  (let
    (
      (located-entry (unwrap! (map-get? archival-entries { entry-identifier: entry-num }) ERR_ENTRY_NOT_FOUND))
      (owner-privilege (map-get? privilege-registry { entry-identifier: entry-num, requester-address: (get owner-address located-entry) }))
    )
    (asserts! (entry-exists entry-num) ERR_ENTRY_NOT_FOUND)
    (asserts! (verify-ownership entry-num tx-sender) ERR_ACCESS_DENIED)
    (asserts! (is-some owner-privilege) ERR_PRIVILEGE_MISSING)
    (asserts! (and (> (len (get name-field located-entry)) u0) (< (len (get name-field located-entry)) u65)) ERR_NAME_INVALID)
    (asserts! (and (> (get quantity-field located-entry) u0) (< (get quantity-field located-entry) u1000000000)) ERR_VALUE_OUT_OF_RANGE)
    (asserts! (and (> (len (get zone-field located-entry)) u0) (< (len (get zone-field located-entry)) u33)) ERR_ZONE_INVALID)
    (asserts! (and (> (len (get details-field located-entry)) u0) (< (len (get details-field located-entry)) u129)) ERR_NAME_INVALID)
    (asserts! (validate-category-array (get category-list located-entry)) ERR_NAME_INVALID)
    (ok true)
  )
)

;; Public operation for authentication token verification
(define-public (verify-security-token (entry-num uint) (token-input uint) (operation-name (string-ascii 32)))
  (let
    (
      (located-entry (unwrap! (map-get? archival-entries { entry-identifier: entry-num }) ERR_ENTRY_NOT_FOUND))
      (located-privilege (unwrap! (map-get? privilege-registry { entry-identifier: entry-num, requester-address: tx-sender }) ERR_PRIVILEGE_MISSING))
      (computed-hash (+ entry-num block-height (get quantity-field located-entry)))
    )
    (asserts! (entry-exists entry-num) ERR_ENTRY_NOT_FOUND)
    (asserts! (verify-access-privilege entry-num tx-sender) ERR_PRIVILEGE_MISSING)
    (asserts! (> (len operation-name) u0) ERR_NAME_INVALID)
    (asserts! (< (len operation-name) u33) ERR_NAME_INVALID)
    (asserts! (> token-input u0) ERR_VERIFICATION_FAILED)
    (asserts! (is-eq (mod computed-hash u1000) (mod token-input u1000)) ERR_VERIFICATION_FAILED)

    (map-set privilege-registry
      { entry-identifier: entry-num, requester-address: tx-sender }
      (merge located-privilege { authorization-block: block-height })
    )
    (ok computed-hash)
  )
)

;; Internal validator for category string format
(define-private (validate-single-category (category-string (string-ascii 32)))
  (and 
    (> (len category-string) u0)
    (< (len category-string) u33)
  )
)

;; Internal validator for category array structure
(define-private (validate-category-array (category-collection (list 10 (string-ascii 32))))
  (and
    (> (len category-collection) u0)
    (<= (len category-collection) u10)
    (is-eq (len (filter validate-single-category category-collection)) (len category-collection))
  )
)

;; Internal utility to verify monitor status
(define-private (check-monitor-status (entry-num uint) (address-to-check principal))
  (is-some (map-get? monitor-registry { monitor-address: address-to-check, monitored-entry: entry-num }))
)

;; Internal utility to verify access privileges
(define-private (verify-access-privilege (entry-num uint) (address-to-check principal))
  (match (map-get? privilege-registry { entry-identifier: entry-num, requester-address: address-to-check })
    located-privilege (get access-granted located-privilege)
    false
  )
)

;; Internal utility to validate principal addresses
(define-private (validate-address (address-input principal))
  (not (is-eq address-input 'ST000000000000000000002AMW42H))
)

;; Internal utility to confirm ownership status
(define-private (verify-ownership (entry-num uint) (address-to-check principal))
  (match (map-get? archival-entries { entry-identifier: entry-num })
    located-entry (is-eq (get owner-address located-entry) address-to-check)
    false
  )
)

;; Internal utility to confirm entry existence
(define-private (entry-exists (entry-num uint))
  (is-some (map-get? archival-entries { entry-identifier: entry-num }))
)

;; Public operation to assign access privileges
(define-public (assign-access-privilege (entry-num uint) (beneficiary-address principal))
  (let
    (
      (located-entry (unwrap! (map-get? archival-entries { entry-identifier: entry-num }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (entry-exists entry-num) ERR_ENTRY_NOT_FOUND)
    (asserts! (verify-ownership entry-num tx-sender) ERR_ACCESS_DENIED)
    (asserts! (not (is-eq beneficiary-address tx-sender)) ERR_VERIFICATION_FAILED)

    (map-set privilege-registry
      { entry-identifier: entry-num, requester-address: beneficiary-address }
      { 
        access-granted: true,
        authorized-by: tx-sender,
        authorization-block: block-height
      }
    )
    (ok true)
  )
)

;; Public operation to register monitoring interest
(define-public (register-monitor-interest (entry-num uint))
  (let
    (
      (located-entry (unwrap! (map-get? archival-entries { entry-identifier: entry-num }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (entry-exists entry-num) ERR_ENTRY_NOT_FOUND)
    (asserts! (verify-access-privilege entry-num tx-sender) ERR_PRIVILEGE_MISSING)
    (asserts! (not (check-monitor-status entry-num tx-sender)) ERR_MONITOR_EXISTS)

    (map-insert monitor-registry
      { monitor-address: tx-sender, monitored-entry: entry-num }
      {
        monitoring-started: block-height,
        monitoring-refreshed: block-height
      }
    )
    (ok true)
  )
)

;; Public operation to establish new archival entry
(define-public (establish-new-entry (name-input (string-ascii 64)) (quantity-input uint) (zone-input (string-ascii 32)) 
                                    (details-input (string-ascii 128)) (categories-input (list 10 (string-ascii 32))))
  (let
    (
      (successive-id (+ (var-get entry-counter) u1))
    )
    (asserts! (> (len name-input) u0) ERR_NAME_INVALID)
    (asserts! (< (len name-input) u65) ERR_NAME_INVALID)
    (asserts! (> quantity-input u0) ERR_VALUE_OUT_OF_RANGE)
    (asserts! (< quantity-input u1000000000) ERR_VALUE_OUT_OF_RANGE)
    (asserts! (> (len zone-input) u0) ERR_ZONE_INVALID)
    (asserts! (< (len zone-input) u33) ERR_ZONE_INVALID)
    (asserts! (> (len details-input) u0) ERR_NAME_INVALID)
    (asserts! (< (len details-input) u129) ERR_NAME_INVALID)
    (asserts! (validate-category-array categories-input) ERR_NAME_INVALID)

    (map-insert archival-entries
      { entry-identifier: successive-id }
      {
        name-field: name-input,
        owner-address: tx-sender,
        quantity-field: quantity-input,
        genesis-block: block-height,
        zone-field: zone-input,
        details-field: details-input,
        category-list: categories-input
      }
    )
    (map-insert privilege-registry
      { entry-identifier: successive-id, requester-address: tx-sender }
      { 
        access-granted: true,
        authorized-by: tx-sender,
        authorization-block: block-height
      }
    )
    (var-set entry-counter successive-id)
    (ok successive-id)
  )
)

;; Public operation to generate audit log entries
(define-public (generate-audit-log (entry-num uint) (event-category (string-ascii 32)) (event-details (string-ascii 96)))
  (let
    (
      (located-entry (unwrap! (map-get? archival-entries { entry-identifier: entry-num }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (entry-exists entry-num) ERR_ENTRY_NOT_FOUND)
    (asserts! (verify-access-privilege entry-num tx-sender) ERR_PRIVILEGE_MISSING)
    (asserts! (> (len event-category) u0) ERR_NAME_INVALID)
    (asserts! (< (len event-category) u33) ERR_NAME_INVALID)
    (asserts! (> (len event-details) u0) ERR_NAME_INVALID)
    (asserts! (< (len event-details) u97) ERR_NAME_INVALID)

    (map-set privilege-registry
      { entry-identifier: entry-num, requester-address: tx-sender }
      { 
        access-granted: true,
        authorized-by: tx-sender,
        authorization-block: block-height
      }
    )
    (ok block-height)
  )
)



;; Read-only query for privilege verification
(define-read-only (check-privilege-status (entry-num uint) (address-to-check principal))
  (ok (verify-access-privilege entry-num address-to-check))
)

;; Public operation to modify entry metadata
(define-public (modify-entry-metadata (entry-num uint) (updated-name (string-ascii 64)) (updated-quantity uint) 
                                     (updated-zone (string-ascii 32)) (updated-details (string-ascii 128)) 
                                     (updated-categories (list 10 (string-ascii 32))))
  (let
    (
      (located-entry (unwrap! (map-get? archival-entries { entry-identifier: entry-num }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (entry-exists entry-num) ERR_ENTRY_NOT_FOUND)
    (asserts! (is-eq (get owner-address located-entry) tx-sender) ERR_ACCESS_DENIED)
    (asserts! (> (len updated-name) u0) ERR_NAME_INVALID)
    (asserts! (< (len updated-name) u65) ERR_NAME_INVALID)
    (asserts! (> updated-quantity u0) ERR_VALUE_OUT_OF_RANGE)
    (asserts! (< updated-quantity u1000000000) ERR_VALUE_OUT_OF_RANGE)
    (asserts! (> (len updated-zone) u0) ERR_ZONE_INVALID)
    (asserts! (< (len updated-zone) u33) ERR_ZONE_INVALID)
    (asserts! (> (len updated-details) u0) ERR_NAME_INVALID)
    (asserts! (< (len updated-details) u129) ERR_NAME_INVALID)
    (asserts! (validate-category-array updated-categories) ERR_NAME_INVALID)

    (map-set archival-entries
      { entry-identifier: entry-num }
      (merge located-entry { 
        name-field: updated-name, 
        quantity-field: updated-quantity, 
        zone-field: updated-zone, 
        details-field: updated-details, 
        category-list: updated-categories 
      })
    )
    (ok true)
  )
)

;; Public operation to handover ownership rights
(define-public (handover-ownership (entry-num uint) (successor-address principal))
  (let
    (
      (located-entry (unwrap! (map-get? archival-entries { entry-identifier: entry-num }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (entry-exists entry-num) ERR_ENTRY_NOT_FOUND)
    (asserts! (verify-ownership entry-num tx-sender) ERR_ACCESS_DENIED)
    (asserts! (not (is-eq successor-address tx-sender)) ERR_VERIFICATION_FAILED)
    (asserts! (validate-address successor-address) ERR_ADDRESS_INVALID)

    (map-set archival-entries
      { entry-identifier: entry-num }
      (merge located-entry { owner-address: successor-address })
    )
    (map-set privilege-registry
      { entry-identifier: entry-num, requester-address: successor-address }
      {
        access-granted: true,
        authorized-by: tx-sender,
        authorization-block: block-height
      }
    )
    (ok true)
  )
)

;; Public operation to remove access privileges
(define-public (remove-access-privilege (entry-num uint) (target-address principal))
  (let
    (
      (located-entry (unwrap! (map-get? archival-entries { entry-identifier: entry-num }) ERR_ENTRY_NOT_FOUND))
      (located-privilege (unwrap! (map-get? privilege-registry { entry-identifier: entry-num, requester-address: target-address }) ERR_ACCESS_DENIED))
    )
    (asserts! (entry-exists entry-num) ERR_ENTRY_NOT_FOUND)
    (asserts! (verify-ownership entry-num tx-sender) ERR_ACCESS_DENIED)
    (asserts! (not (is-eq target-address tx-sender)) ERR_VERIFICATION_FAILED)

    (map-delete privilege-registry { entry-identifier: entry-num, requester-address: target-address })
    (if (check-monitor-status entry-num target-address)
      (map-delete monitor-registry { monitor-address: target-address, monitored-entry: entry-num })
      true
    )
    (ok true)
  )
)

;; Public operation for administrative ownership override
(define-public (administrative-ownership-override (entry-num uint) (successor-address principal) (justification-text (string-ascii 64)))
  (let
    (
      (located-entry (unwrap! (map-get? archival-entries { entry-identifier: entry-num }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (is-eq tx-sender CONTRACT_DEPLOYER) ERR_ACCESS_DENIED)
    (asserts! (entry-exists entry-num) ERR_ENTRY_NOT_FOUND)
    (asserts! (validate-address successor-address) ERR_ADDRESS_INVALID)
    (asserts! (> (len justification-text) u0) ERR_NAME_INVALID)
    (asserts! (< (len justification-text) u65) ERR_NAME_INVALID)
    (asserts! (not (is-eq successor-address (get owner-address located-entry))) ERR_VERIFICATION_FAILED)

    (map-set archival-entries
      { entry-identifier: entry-num }
      (merge located-entry { owner-address: successor-address })
    )
    (map-set privilege-registry
      { entry-identifier: entry-num, requester-address: successor-address }
      {
        access-granted: true,
        authorized-by: CONTRACT_DEPLOYER,
        authorization-block: block-height
      }
    )
    (ok true)
  )
)

