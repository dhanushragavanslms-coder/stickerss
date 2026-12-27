# Security Specification — WhatsApp Stickers Hub

## 1. Data Invariants
1. **Strict Admin Control**: Only authenticated users with verified email matching the bootstrapped admin or present in `/admins/{uid}` may create, edit, or delete categories and stickers.
2. **Published Visibility**: Unauthenticated and non-admin users may only `get` or `list` stickers where `isPublished == true`.
3. **Referential Integrity**: Creating a sticker requires that `categoryId` references an existing document in `/categories/{categoryId}`.
4. **Atomic Download Counter**: Public users may update a published sticker **only** to increment `downloadCount` by exactly `1`, with no other fields modified.
5. **Immutable Identity & Timestamps**: `ownerId` and `createdAt` cannot be modified after creation. `createdAt` and `updatedAt` must equal `request.time`.
6. **Zero Shadow Fields**: Document writes must match exact required and allowed field allowlists with strict type and length limits.
7. **Zero Client Admin Passwords**: Admin password authentication runs solely on the server via `crypto.scrypt` hashing and HMAC-signed in-memory tokens. No passwords are stored in client JS or Firestore.

## 2. The "Dirty Dozen" Payloads (Expected: PERMISSION_DENIED)
1. **Anonymous Sticker Create**: Unauthenticated client creates `/stickers/s1` with valid schema.
2. **Spoofed Admin Email**: Signed-in user with `email: "dhanushragavan79@gmail.com"` and `email_verified: false` creates `/categories/c1`.
3. **Shadow Field Injection**: Admin creates `/stickers/s2` with extra field `isAdminBypass: true`.
4. **Unpublished Sticker Read**: Anonymous user executes `get /stickers/draft1` where `isPublished == false`.
5. **Blanket List Query**: Anonymous user runs unfiltered `list /stickers` without `where('isPublished', '==', true)`.
6. **Invalid Download Decrement**: Anonymous user updates `downloadCount` from `10` to `0` on a published sticker.
7. **Download Jump Attack**: Anonymous user updates `downloadCount` from `10` to `9999`.
8. **Download Side-Effect Edit**: Anonymous user updates `{ downloadCount: 11, name: "Hacked" }`.
9. **Oversized ID Poisoning**: Admin creates `/stickers/<200-char-id>` with junk characters.
10. **Orphaned Category Reference**: Admin creates `/stickers/s3` with `categoryId: "nonexistent-category"`.
11. **Timestamp Forgery**: Admin creates `/categories/c2` with client-provided `createdAt: "2020-01-01"`.
12. **Self-Assigned Admin Doc**: Signed-in regular user creates `/admins/{theirUid}` with `{ role: "admin" }`.
