// Tests of who may mention everyone with "@all" (hasRights.ts of upstream after ci/patch.py, W-092), run by
// ci/patch_test.py with Node.js, which strips the types: MENTION_ALL_RIGHTS names the file to test, the patched
// hasRights.ts without its imports, which are types only.
import assert from 'node:assert/strict';
import {test} from 'node:test';

const {default: hasRights} = await import(process.env.MENTION_ALL_RIGHTS);

const banned = (pFlags = {}) => ({_: 'chatBannedRights', pFlags, until_date: 0});
const admin = {_: 'chatAdminRights', pFlags: {pin_messages: true}};
const group = (options = {}) => ({
  _: 'chat',
  id: 1,
  pFlags: {...(options.creator && {creator: true})},
  ...(options.admin && {admin_rights: admin}),
  default_banned_rights: banned(options.defaultBanned)
});
const supergroup = (options = {}) => ({
  _: 'channel',
  id: 2,
  pFlags: {megagroup: true, ...options.pFlags, ...(options.creator && {creator: true})},
  ...(options.admin && {admin_rights: admin}),
  ...(options.banned && {banned_rights: banned(options.banned)}),
  default_banned_rights: banned(options.defaultBanned)
});

test('every member may by default', () => {
  assert.equal(hasRights(group(), 'mention_all'), true);
  assert.equal(hasRights(supergroup(), 'mention_all'), true);
});

test('the group restricts it to admins', () => {
  const defaultBanned = {mention_all: true};
  assert.equal(hasRights(group({defaultBanned}), 'mention_all'), false);
  assert.equal(hasRights(supergroup({defaultBanned}), 'mention_all'), false);
  assert.equal(hasRights(group({defaultBanned, admin: true}), 'mention_all'), true);
  assert.equal(hasRights(supergroup({defaultBanned, admin: true}), 'mention_all'), true);
  assert.equal(hasRights(group({defaultBanned, creator: true}), 'mention_all'), true);
  assert.equal(hasRights(supergroup({defaultBanned, creator: true}), 'mention_all'), true);
});

test('a member of a supergroup restricted alone', () => {
  assert.equal(hasRights(supergroup({banned: {mention_all: true}}), 'mention_all'), false);
  // * restrictions of something else leave it, and the group's own one still holds with them
  assert.equal(hasRights(supergroup({banned: {send_polls: true}}), 'mention_all'), true);
  assert.equal(hasRights(supergroup({banned: {send_polls: true}, defaultBanned: {mention_all: true}}), 'mention_all'), false);
});

test('the toggles of the Permissions screen', () => {
  // * the group's defaults, and a member's exception, which shows the defaults combined in
  const chat = supergroup({defaultBanned: {mention_all: true}});
  assert.equal(hasRights(chat, 'mention_all', chat.default_banned_rights), false);
  assert.equal(hasRights(supergroup(), 'mention_all', banned()), true);
  assert.equal(hasRights(supergroup(), 'mention_all', banned({mention_all: true})), false);
  assert.equal(hasRights(group(), 'mention_all', banned({mention_all: true})), false);
});

test('only groups', () => {
  for(const pFlags of [{broadcast: true, megagroup: false}, {monoforum: true}]) {
    assert.equal(hasRights(supergroup({pFlags}), 'mention_all'), false, JSON.stringify(pFlags));
    assert.equal(hasRights(supergroup({pFlags, admin: true}), 'mention_all'), false, JSON.stringify(pFlags));
  }
  assert.equal(hasRights({...supergroup(), _: 'community'}, 'mention_all', admin), false);
});
