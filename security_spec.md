# CyberSentry NG Security Specification (Phase 0 TDD)

## 1. Data Invariants
1. User profiles at `/users/{userId}` contain PII (`email`, `displayName`) and are readable/writable strictly by the owning authenticated user (`request.auth.uid == userId`) or a verified admin. Listing `/users` is denied.
2. Users cannot self-assign elevated roles during registration or update (`role` must equal `'analyst'` on create and remain immutable on update unless modified by a verified admin).
3. Every `/threatReports/{reportId}` and `/blockedRules/{ruleId}` document must have an `ownerId` matching `request.auth.uid` on creation, and `ownerId` and `createdAt` are immutable on update.
4. All timestamps (`createdAt`, `updatedAt`) must strictly equal `request.time` on creation and `updatedAt` must equal `request.time` on updates.
5. `iocs` arrays in `ThreatReport` are strictly bounded to `<= 20` elements, and all string fields enforce explicit `.size()` boundaries.
6. Resolved threat reports (`status == 'resolved'`) are terminally locked against non-admin updates.
7. List queries on `/threatReports` and `/blockedRules` enforce `resource.data.ownerId == request.auth.uid` (or verified admin) at the rule level.

## 2. The "Dirty Dozen" Adversarial Payloads (Must Return PERMISSION_DENIED)
1. **Unauthenticated Write**: Creating `/threatReports/rep_1` without `request.auth`.
2. **Email Unverified Write**: Creating `/blockedRules/rule_1` with `email_verified: false`.
3. **Identity Spoofing**: Creating `/threatReports/rep_2` where `ownerId != request.auth.uid`.
4. **Shadow Field Injection**: Creating `/users/{uid}` with extra field `isAdmin: true`.
5. **Self-Role Escalation**: Creating `/users/{uid}` with `role: 'superadmin'`.
6. **Cross-Tenant PII Read**: Reading `/users/{otherUid}` as a non-admin user.
7. **Unscoped List Query**: Listing `/threatReports` without filtering `ownerId == request.auth.uid`.
8. **ID Poisoning**: Creating `/blockedRules/bad$id!!withSpaces` (fails `isValidId`).
9. **Resource Exhaustion**: Creating `/threatReports/rep_3` with `targetInput` > 2000 characters or `iocs.size() > 20`.
10. **Client Timestamp Forgery**: Creating `/blockedRules/rule_2` with `createdAt` different from `request.time`.
11. **Terminal State Bypass**: Updating a `threatReports` doc whose `status == 'resolved'` as a non-admin owner.
12. **Admin Email Spoof**: Accessing another user's report using the admin email string when `email_verified == false`.
