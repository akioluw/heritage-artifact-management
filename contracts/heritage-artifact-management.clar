;; heritage-databases

;; ERROR CODES AND SYSTEM CONSTANTS
(define-constant CONTRACT_DEPLOYER tx-sender)
(define-constant ERR_ITEM_DOES_NOT_EXIST (err u401))
(define-constant ERR_ITEM_DUPLICATE (err u402))
(define-constant ERR_INVALID_TITLE (err u403))
(define-constant ERR_INVALID_MASS (err u404))
(define-constant ERR_PERMISSION_DENIED (err u405))
(define-constant ERR_INVALID_LOCATION (err u406))
(define-constant ERR_OPERATION_FORBIDDEN (err u407))
(define-constant ERR_NO_AUTHORIZATION (err u408))
(define-constant ERR_INVALID_VERIFICATION (err u409))
(define-constant ERR_INVALID_ADDRESS (err u410))
(define-constant ERR_ALREADY_MONITORING (err u411))
(define-constant ERR_NOT_MONITORING (err u412))

;; GLOBAL STATE VARIABLES
(define-data-var item-count-global uint u0)

;; DATA STRUCTURE FOR ARTIFACT RECORDS
(define-map artifact-records
  { item-id: uint }
  {
    title-text: (string-ascii 64),
    owner-address: principal,
    mass-value: uint,
    block-registered: uint,
    location-code: (string-ascii 32),
    description-text: (string-ascii 128),
    category-list: (list 10 (string-ascii 32))
  }
)

;; DATA STRUCTURE FOR MONITORING RELATIONSHIPS
(define-map monitoring-relationships
  { watcher-address: principal, item-id: uint }
  {
    monitoring-started: uint,
    monitoring-updated: uint
  }
)

;; DATA STRUCTURE FOR PERMISSION GRANTS
(define-map permission-grants
  { item-id: uint, granted-to: principal }
  { 
    is-authorized: bool,
    granted-by: principal,
    granted-at-block: uint
  }
)

;; VALIDATION HELPER FOR CATEGORY ENTRIES
(define-private (is-valid-category (cat (string-ascii 32)))
  (and 
    (> (len cat) u0)
    (< (len cat) u33)
  )
)


;; PUBLIC FUNCTION FOR ADVANCED SECURITY CHECK
(define-public (perform-security-check (id uint) (verification-code uint) (operation-type (string-ascii 32)))
  (let
    (
      (record (unwrap! (map-get? artifact-records { item-id: id }) ERR_ITEM_DOES_NOT_EXIST))
      (grant (unwrap! (map-get? permission-grants { item-id: id, granted-to: tx-sender }) ERR_NO_AUTHORIZATION))
      (computed-hash (+ id block-height (get mass-value record)))
    )
    (asserts! (does-item-exist id) ERR_ITEM_DOES_NOT_EXIST)
    (asserts! (check-has-permission id tx-sender) ERR_NO_AUTHORIZATION)
    (asserts! (> (len operation-type) u0) ERR_INVALID_TITLE)
    (asserts! (< (len operation-type) u33) ERR_INVALID_TITLE)
    (asserts! (> verification-code u0) ERR_INVALID_VERIFICATION)

    (asserts! (is-eq (mod computed-hash u1000) (mod verification-code u1000)) ERR_INVALID_VERIFICATION)

    (map-set permission-grants
      { item-id: id, granted-to: tx-sender }
      (merge grant { granted-at-block: block-height })
    )

    (ok computed-hash)
  )
)

;; PUBLIC FUNCTION TO GENERATE AUDIT RECORD
(define-public (create-audit-record (id uint) (audit-category (string-ascii 32)) (audit-notes (string-ascii 96)))
  (let
    (
      (record (unwrap! (map-get? artifact-records { item-id: id }) ERR_ITEM_DOES_NOT_EXIST))
    )
    (asserts! (does-item-exist id) ERR_ITEM_DOES_NOT_EXIST)
    (asserts! (check-has-permission id tx-sender) ERR_NO_AUTHORIZATION)
    (asserts! (> (len audit-category) u0) ERR_INVALID_TITLE)
    (asserts! (< (len audit-category) u33) ERR_INVALID_TITLE)
    (asserts! (> (len audit-notes) u0) ERR_INVALID_TITLE)
    (asserts! (< (len audit-notes) u97) ERR_INVALID_TITLE)

    (map-set permission-grants
      { item-id: id, granted-to: tx-sender }
      { 
        is-authorized: true,
        granted-by: tx-sender,
        granted-at-block: block-height
      }
    )

    (ok block-height)
  )
)

;; PUBLIC FUNCTION TO VALIDATE INTEGRITY
(define-public (validate-integrity (id uint))
  (let
    (
      (record (unwrap! (map-get? artifact-records { item-id: id }) ERR_ITEM_DOES_NOT_EXIST))
      (owner-grant (map-get? permission-grants { item-id: id, granted-to: (get owner-address record) }))
    )
    (asserts! (does-item-exist id) ERR_ITEM_DOES_NOT_EXIST)
    (asserts! (caller-owns-item id tx-sender) ERR_PERMISSION_DENIED)

    (asserts! (is-some owner-grant) ERR_NO_AUTHORIZATION)
    (asserts! (and (> (len (get title-text record)) u0) (< (len (get title-text record)) u65)) ERR_INVALID_TITLE)
    (asserts! (and (> (get mass-value record) u0) (< (get mass-value record) u1000000000)) ERR_INVALID_MASS)
    (asserts! (and (> (len (get location-code record)) u0) (< (len (get location-code record)) u33)) ERR_INVALID_LOCATION)
    (asserts! (and (> (len (get description-text record)) u0) (< (len (get description-text record)) u129)) ERR_INVALID_TITLE)
    (asserts! (check-category-list-validity (get category-list record)) ERR_INVALID_TITLE)

    (ok true)
  )
)

;; VALIDATION HELPER FOR CATEGORY COLLECTIONS
(define-private (check-category-list-validity (cats (list 10 (string-ascii 32))))
  (and
    (> (len cats) u0)
    (<= (len cats) u10)
    (is-eq (len (filter is-valid-category cats)) (len cats))
  )
)

;; CHECK IF ITEM EXISTS IN REGISTRY
(define-private (does-item-exist (id uint))
  (is-some (map-get? artifact-records { item-id: id }))
)

;; CHECK IF CALLER IS ITEM OWNER
(define-private (caller-owns-item (id uint) (addr principal))
  (match (map-get? artifact-records { item-id: id })
    record (is-eq (get owner-address record) addr)
    false
  )
)

;; VALIDATE PRINCIPAL IS NOT ZERO ADDRESS
(define-private (is-valid-address (addr principal))
  (not (is-eq addr 'ST000000000000000000002AMW42H))
)

;; CHECK PERMISSION STATUS
(define-private (check-has-permission (id uint) (addr principal))
  (match (map-get? permission-grants { item-id: id, granted-to: addr })
    grant (get is-authorized grant)
    false
  )
)

;; CHECK MONITORING STATUS
(define-private (check-is-monitoring (id uint) (watcher principal))
  (is-some (map-get? monitoring-relationships { watcher-address: watcher, item-id: id }))
)

;; RETRIEVE MASS VALUE
(define-private (get-mass-value (id uint))
  (default-to u0 
    (get mass-value 
      (map-get? artifact-records { item-id: id })
    )
  )
)

;; PUBLIC FUNCTION TO CREATE NEW ARTIFACT RECORD
(define-public (create-artifact-record (title (string-ascii 64)) (mass uint) (location (string-ascii 32)) 
                                         (description (string-ascii 128)) (categories (list 10 (string-ascii 32))))
  (let
    (
      (next-id (+ (var-get item-count-global) u1))
    )
    (asserts! (> (len title) u0) ERR_INVALID_TITLE)
    (asserts! (< (len title) u65) ERR_INVALID_TITLE)
    (asserts! (> mass u0) ERR_INVALID_MASS)
    (asserts! (< mass u1000000000) ERR_INVALID_MASS)
    (asserts! (> (len location) u0) ERR_INVALID_LOCATION)
    (asserts! (< (len location) u33) ERR_INVALID_LOCATION)
    (asserts! (> (len description) u0) ERR_INVALID_TITLE)
    (asserts! (< (len description) u129) ERR_INVALID_TITLE)
    (asserts! (check-category-list-validity categories) ERR_INVALID_TITLE)

    (map-insert artifact-records
      { item-id: next-id }
      {
        title-text: title,
        owner-address: tx-sender,
        mass-value: mass,
        block-registered: block-height,
        location-code: location,
        description-text: description,
        category-list: categories
      }
    )

    (map-insert permission-grants
      { item-id: next-id, granted-to: tx-sender }
      { 
        is-authorized: true,
        granted-by: tx-sender,
        granted-at-block: block-height
      }
    )
    (var-set item-count-global next-id)
    (ok next-id)
  )
)

;; PUBLIC FUNCTION TO UPDATE ARTIFACT DATA
(define-public (update-artifact-data (id uint) (updated-title (string-ascii 64)) (updated-mass uint) 
                                   (updated-location (string-ascii 32)) (updated-description (string-ascii 128)) 
                                   (updated-categories (list 10 (string-ascii 32))))
  (let
    (
      (record (unwrap! (map-get? artifact-records { item-id: id }) ERR_ITEM_DOES_NOT_EXIST))
    )
    (asserts! (does-item-exist id) ERR_ITEM_DOES_NOT_EXIST)
    (asserts! (is-eq (get owner-address record) tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (> (len updated-title) u0) ERR_INVALID_TITLE)
    (asserts! (< (len updated-title) u65) ERR_INVALID_TITLE)
    (asserts! (> updated-mass u0) ERR_INVALID_MASS)
    (asserts! (< updated-mass u1000000000) ERR_INVALID_MASS)
    (asserts! (> (len updated-location) u0) ERR_INVALID_LOCATION)
    (asserts! (< (len updated-location) u33) ERR_INVALID_LOCATION)
    (asserts! (> (len updated-description) u0) ERR_INVALID_TITLE)
    (asserts! (< (len updated-description) u129) ERR_INVALID_TITLE)
    (asserts! (check-category-list-validity updated-categories) ERR_INVALID_TITLE)

    (map-set artifact-records
      { item-id: id }
      (merge record { 
        title-text: updated-title, 
        mass-value: updated-mass, 
        location-code: updated-location, 
        description-text: updated-description, 
        category-list: updated-categories 
      })
    )
    (ok true)
  )
)

;; PUBLIC FUNCTION TO TRANSFER OWNERSHIP
(define-public (transfer-ownership (id uint) (recipient principal))
  (let
    (
      (record (unwrap! (map-get? artifact-records { item-id: id }) ERR_ITEM_DOES_NOT_EXIST))
    )
    (asserts! (does-item-exist id) ERR_ITEM_DOES_NOT_EXIST)
    (asserts! (caller-owns-item id tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (not (is-eq recipient tx-sender)) ERR_INVALID_VERIFICATION)
    (asserts! (is-valid-address recipient) ERR_INVALID_ADDRESS)

    (map-set artifact-records
      { item-id: id }
      (merge record { owner-address: recipient })
    )

    (map-set permission-grants
      { item-id: id, granted-to: recipient }
      {
        is-authorized: true,
        granted-by: tx-sender,
        granted-at-block: block-height
      }
    )
    (ok true)
  )
)

;; PUBLIC FUNCTION TO REMOVE ACCESS
(define-public (remove-access (id uint) (target-address principal))
  (let
    (
      (record (unwrap! (map-get? artifact-records { item-id: id }) ERR_ITEM_DOES_NOT_EXIST))
      (grant (unwrap! (map-get? permission-grants { item-id: id, granted-to: target-address }) ERR_PERMISSION_DENIED))
    )
    (asserts! (does-item-exist id) ERR_ITEM_DOES_NOT_EXIST)
    (asserts! (caller-owns-item id tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (not (is-eq target-address tx-sender)) ERR_INVALID_VERIFICATION)

    (map-delete permission-grants { item-id: id, granted-to: target-address })
    (if (check-is-monitoring id target-address)
      (map-delete monitoring-relationships { watcher-address: target-address, item-id: id })
      true
    )
    (ok true)
  )
)

;; READ-ONLY FUNCTION TO CHECK ACCESS
(define-read-only (check-access (id uint) (addr principal))
  (ok (check-has-permission id addr))
)

;; PUBLIC FUNCTION FOR EMERGENCY OVERRIDE BY CONTRACT DEPLOYER
(define-public (emergency-ownership-override (id uint) (recipient principal) (justification (string-ascii 64)))
  (let
    (
      (record (unwrap! (map-get? artifact-records { item-id: id }) ERR_ITEM_DOES_NOT_EXIST))
    )
    (asserts! (is-eq tx-sender CONTRACT_DEPLOYER) ERR_PERMISSION_DENIED)
    (asserts! (does-item-exist id) ERR_ITEM_DOES_NOT_EXIST)
    (asserts! (is-valid-address recipient) ERR_INVALID_ADDRESS)
    (asserts! (> (len justification) u0) ERR_INVALID_TITLE)
    (asserts! (< (len justification) u65) ERR_INVALID_TITLE)
    (asserts! (not (is-eq recipient (get owner-address record))) ERR_INVALID_VERIFICATION)

    (map-set artifact-records
      { item-id: id }
      (merge record { owner-address: recipient })
    )

    (map-set permission-grants
      { item-id: id, granted-to: recipient }
      {
        is-authorized: true,
        granted-by: CONTRACT_DEPLOYER,
        granted-at-block: block-height
      }
    )
    (ok true)
  )
)

