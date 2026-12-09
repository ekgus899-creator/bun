# Security Specification & Payload-First TDD

## 1. Data Invariants

1. **Identity Integrity**: Every document in `/lost_items/{itemId}` must have `ownerId == request.auth.uid` on creation, and `ownerId` is immutable on update.
2. **Verified Authentication**: All write operations require `request.auth != null && request.auth.token.email_verified == true`.
3. **Initial & Terminal State**: New items MUST start with `status == "보관중"` and without `returnedAt`. Only a single valid transition `"보관중" -> "반환 완료"` is allowed, after which the document is terminally locked against further updates.
4. **Strict Key & Size Boundaries**: Shadow/unknown fields are rejected via `keys().hasAll(...) && keys().hasOnly(...)` on create and `affectedKeys().hasOnly(...)` on update. All string fields enforce `minLength` and `maxLength` matching `firebase-blueprint.json`.
5. **Temporal Integrity**: `createdAt`, `updatedAt`, and `returnedAt` must match `request.time`.
6. **Query Scoping**: `allow list` enforces `resource.data.ownerId == request.auth.uid`, preventing unauthenticated or cross-user list scraping.

## 2. The "Dirty Dozen" Adversarial Payloads

1. **Unauthenticated Create**: Missing `request.auth` -> `PERMISSION_DENIED`.
2. **Unverified Email Create**: `email_verified == false` -> `PERMISSION_DENIED`.
3. **Identity Spoofing Create**: `ownerId` set to another user's UID -> `PERMISSION_DENIED`.
4. **Invalid Initial Status**: Create with `status: "반환 완료"` -> `PERMISSION_DENIED`.
5. **Shadow Field Injection**: Create including extra field `isAdmin: true` -> `PERMISSION_DENIED`.
6. **Oversized `itemName`**: `itemName` length > 100 chars -> `PERMISSION_DENIED`.
7. **Empty `foundLocation`**: `foundLocation: ""` -> `PERMISSION_DENIED`.
8. **Client-Forged Timestamp**: `createdAt` not equal to `request.time` -> `PERMISSION_DENIED`.
9. **Path Variable Poisoning**: Document ID containing invalid characters or length > 128 -> `PERMISSION_DENIED`.
10. **Cross-User Read/Update**: User B attempting `get`, `update`, or `delete` on User A's item -> `PERMISSION_DENIED`.
11. **Terminal State Bypass**: Updating an item whose existing `status` is already `"반환 완료"` -> `PERMISSION_DENIED`.
12. **Update Field Hijack**: Updating `itemName` or `ownerId` during status transition -> `PERMISSION_DENIED`.
