import fs from 'node:fs';
import {
  assertFails,
  assertSucceeds,
  initializeTestEnvironment,
  type RulesTestEnvironment,
} from '@firebase/rules-unit-testing';
import {
  collection,
  doc,
  getDocs,
  serverTimestamp,
  setDoc,
  updateDoc,
} from 'firebase/firestore';

let testEnv: RulesTestEnvironment;

export async function runSecurityTests() {
  testEnv = await initializeTestEnvironment({
    projectId: 'lost-found-security-test',
    firestore: {
      rules: fs.readFileSync('firestore.rules', 'utf8'),
    },
  });

  const client = testEnv.unauthenticatedContext();

  const validPayload = () => ({
    itemName: '검정 장우산',
    category: '우산',
    foundLocation: '본관 1층 로비',
    status: '보관중',
    createdAt: serverTimestamp(),
    updatedAt: serverTimestamp(),
  });

  // State Shortcutting on Create -> PERMISSION_DENIED
  await assertFails(
    setDoc(doc(client.firestore(), 'lostItems', 'item_bad_status'), {
      ...validPayload(),
      status: '반환 완료',
    })
  );

  // Ghost Field Injection -> PERMISSION_DENIED
  await assertFails(
    setDoc(doc(client.firestore(), 'lostItems', 'item_ghost'), {
      ...validPayload(),
      isAdmin: true,
    })
  );

  // Client-Spoofed Timestamp -> PERMISSION_DENIED
  await assertFails(
    setDoc(doc(client.firestore(), 'lostItems', 'item_time'), {
      ...validPayload(),
      createdAt: new Date('2020-01-01T00:00:00Z'),
    })
  );

  // Resource Poisoning (Oversized String) -> PERMISSION_DENIED
  await assertFails(
    setDoc(doc(client.firestore(), 'lostItems', 'item_long'), {
      ...validPayload(),
      itemName: 'A'.repeat(101),
    })
  );

  // Path ID Poisoning -> PERMISSION_DENIED
  await assertFails(
    setDoc(doc(client.firestore(), 'lostItems', 'bad$id!chars'), validPayload())
  );

  // Valid create -> SUCCEEDS
  await assertSucceeds(
    setDoc(doc(client.firestore(), 'lostItems', 'item_valid_1'), validPayload())
  );

  // Immutable Field Mutation -> PERMISSION_DENIED
  await assertFails(
    updateDoc(doc(client.firestore(), 'lostItems', 'item_valid_1'), {
      itemName: '변조된 물품명',
      status: '반환 완료',
      updatedAt: serverTimestamp(),
    })
  );

  // Valid transition to Terminal State -> SUCCEEDS
  await assertSucceeds(
    updateDoc(doc(client.firestore(), 'lostItems', 'item_valid_1'), {
      status: '반환 완료',
      updatedAt: serverTimestamp(),
    })
  );

  // Terminal State Violation -> PERMISSION_DENIED
  await assertFails(
    updateDoc(doc(client.firestore(), 'lostItems', 'item_valid_1'), {
      status: '보관중',
      updatedAt: serverTimestamp(),
    })
  );

  // List query -> SUCCEEDS
  await assertSucceeds(getDocs(collection(client.firestore(), 'lostItems')));

  await testEnv.cleanup();
}
