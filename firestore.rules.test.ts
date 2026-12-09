import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

/**
 * Payload-First Security Rule Verification Spec ("Dirty Dozen" Payloads)
 * Mirrors the exact invariants enforced in firestore.rules and firebase-blueprint.json.
 */

interface LostItemPayload {
  itemName?: unknown;
  category?: unknown;
  foundLocation?: unknown;
  foundDate?: unknown;
  retentionDays?: unknown;
  status?: unknown;
  ownerId?: unknown;
  createdAt?: unknown;
  updatedAt?: unknown;
  returnedAt?: unknown;
  [extraKey: string]: unknown;
}

const REQUEST_TIME = 'SERVER_TIME';
const VALID_ID_REGEX = /^[a-zA-Z0-9_-]+$/;
const VALID_DATE_REGEX = /^[0-9]{4}-[0-9]{2}-[0-9]{2}$/;

function simulateCreate(
  auth: { uid: string; emailVerified: boolean } | null,
  itemId: string,
  payload: LostItemPayload
): 'ALLOW' | 'PERMISSION_DENIED' {
  if (!auth || !auth.emailVerified) return 'PERMISSION_DENIED';
  if (typeof itemId !== 'string' || itemId.length > 128 || !VALID_ID_REGEX.test(itemId)) {
    return 'PERMISSION_DENIED';
  }
  const required = ['itemName', 'category', 'foundLocation', 'status', 'ownerId', 'createdAt', 'updatedAt'];
  const allowed = [...required, 'foundDate', 'retentionDays', 'returnedAt'];
  const keys = Object.keys(payload);
  if (!required.every((k) => keys.includes(k)) || !keys.every((k) => allowed.includes(k))) {
    return 'PERMISSION_DENIED';
  }
  if (typeof payload.itemName !== 'string' || payload.itemName.length < 1 || payload.itemName.length > 100) {
    return 'PERMISSION_DENIED';
  }
  if (typeof payload.category !== 'string' || payload.category.length < 1 || payload.category.length > 50) {
    return 'PERMISSION_DENIED';
  }
  if (typeof payload.foundLocation !== 'string' || payload.foundLocation.length < 1 || payload.foundLocation.length > 150) {
    return 'PERMISSION_DENIED';
  }
  if ('foundDate' in payload) {
    if (typeof payload.foundDate !== 'string' || payload.foundDate.length !== 10 || !VALID_DATE_REGEX.test(payload.foundDate)) {
      return 'PERMISSION_DENIED';
    }
  }
  if ('retentionDays' in payload) {
    if (typeof payload.retentionDays !== 'number' || !Number.isInteger(payload.retentionDays) || payload.retentionDays < 0 || payload.retentionDays > 36500) {
      return 'PERMISSION_DENIED';
    }
  }
  if (payload.status !== '보관중') return 'PERMISSION_DENIED';
  if ('returnedAt' in payload) return 'PERMISSION_DENIED';
  if (payload.ownerId !== auth.uid) return 'PERMISSION_DENIED';
  if (payload.createdAt !== REQUEST_TIME || payload.updatedAt !== REQUEST_TIME) {
    return 'PERMISSION_DENIED';
  }
  return 'ALLOW';
}

function simulateUpdate(
  auth: { uid: string; emailVerified: boolean } | null,
  itemId: string,
  existing: LostItemPayload,
  incoming: LostItemPayload
): 'ALLOW' | 'PERMISSION_DENIED' {
  if (!auth || !auth.emailVerified) return 'PERMISSION_DENIED';
  if (typeof itemId !== 'string' || itemId.length > 128 || !VALID_ID_REGEX.test(itemId)) {
    return 'PERMISSION_DENIED';
  }
  if (existing.ownerId !== auth.uid || incoming.ownerId !== existing.ownerId) {
    return 'PERMISSION_DENIED';
  }
  if (existing.status !== '보관중') return 'PERMISSION_DENIED';
  if (incoming.status !== '반환 완료') return 'PERMISSION_DENIED';
  if (incoming.updatedAt !== REQUEST_TIME || incoming.returnedAt !== REQUEST_TIME) {
    return 'PERMISSION_DENIED';
  }
  if (incoming.createdAt !== existing.createdAt) return 'PERMISSION_DENIED';

  const allowedDiff = new Set(['status', 'updatedAt', 'returnedAt']);
  const allKeys = new Set([...Object.keys(existing), ...Object.keys(incoming)]);
  for (const key of allKeys) {
    if (existing[key] !== incoming[key] && !allowedDiff.has(key)) {
      return 'PERMISSION_DENIED';
    }
  }
  return 'ALLOW';
}

describe('Dirty Dozen LostItem Security Invariants', () => {
  const validAuth = { uid: 'user_abc123', emailVerified: true };
  const baseValidCreate: LostItemPayload = {
    itemName: '검정 장우산',
    category: '우산',
    foundLocation: '1층 로비',
    status: '보관중',
    ownerId: 'user_abc123',
    createdAt: REQUEST_TIME,
    updatedAt: REQUEST_TIME,
  };

  it('1. Rejects unauthenticated create', () => {
    assert.equal(simulateCreate(null, 'item1', baseValidCreate), 'PERMISSION_DENIED');
  });

  it('2. Rejects unverified email create', () => {
    assert.equal(
      simulateCreate({ uid: 'user_abc123', emailVerified: false }, 'item1', baseValidCreate),
      'PERMISSION_DENIED'
    );
  });

  it('3. Rejects identity spoofing on create', () => {
    assert.equal(
      simulateCreate(validAuth, 'item1', { ...baseValidCreate, ownerId: 'other_user' }),
      'PERMISSION_DENIED'
    );
  });

  it('4. Rejects invalid initial status', () => {
    assert.equal(
      simulateCreate(validAuth, 'item1', { ...baseValidCreate, status: '반환 완료', returnedAt: REQUEST_TIME }),
      'PERMISSION_DENIED'
    );
  });

  it('5. Rejects shadow field injection', () => {
    assert.equal(
      simulateCreate(validAuth, 'item1', { ...baseValidCreate, isAdmin: true }),
      'PERMISSION_DENIED'
    );
  });

  it('6. Rejects oversized itemName (> 100 chars)', () => {
    assert.equal(
      simulateCreate(validAuth, 'item1', { ...baseValidCreate, itemName: 'a'.repeat(101) }),
      'PERMISSION_DENIED'
    );
  });

  it('7. Rejects empty foundLocation', () => {
    assert.equal(
      simulateCreate(validAuth, 'item1', { ...baseValidCreate, foundLocation: '' }),
      'PERMISSION_DENIED'
    );
  });

  it('8. Rejects client-forged timestamp', () => {
    assert.equal(
      simulateCreate(validAuth, 'item1', { ...baseValidCreate, createdAt: '2026-01-01T00:00:00Z' }),
      'PERMISSION_DENIED'
    );
  });

  it('9. Rejects path variable poisoning', () => {
    assert.equal(simulateCreate(validAuth, 'invalid id/slash', baseValidCreate), 'PERMISSION_DENIED');
  });

  it('10. Rejects cross-user update', () => {
    assert.equal(
      simulateUpdate(
        { uid: 'attacker_uid', emailVerified: true },
        'item1',
        baseValidCreate,
        { ...baseValidCreate, status: '반환 완료', updatedAt: REQUEST_TIME, returnedAt: REQUEST_TIME }
      ),
      'PERMISSION_DENIED'
    );
  });

  it('11. Rejects update after terminal state (반환 완료)', () => {
    const returnedItem = {
      ...baseValidCreate,
      status: '반환 완료',
      returnedAt: REQUEST_TIME,
    };
    assert.equal(
      simulateUpdate(validAuth, 'item1', returnedItem, { ...returnedItem, status: '보관중' }),
      'PERMISSION_DENIED'
    );
  });

  it('12. Rejects unauthorized field mutation during status update', () => {
    assert.equal(
      simulateUpdate(validAuth, 'item1', baseValidCreate, {
        ...baseValidCreate,
        itemName: '변조된 물품명',
        status: '반환 완료',
        updatedAt: REQUEST_TIME,
        returnedAt: REQUEST_TIME,
      }),
      'PERMISSION_DENIED'
    );
  });

  it('Allows valid create and valid 반환 완료 transition', () => {
    assert.equal(simulateCreate(validAuth, 'item_01', baseValidCreate), 'ALLOW');
    assert.equal(
      simulateUpdate(validAuth, 'item_01', baseValidCreate, {
        ...baseValidCreate,
        status: '반환 완료',
        updatedAt: REQUEST_TIME,
        returnedAt: REQUEST_TIME,
      }),
      'ALLOW'
    );
  });
});
