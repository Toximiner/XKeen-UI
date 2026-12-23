import assert from 'node:assert/strict'
import test from 'node:test'
import {
  insertTopLevelBlock,
  markerBegin,
  parseMarkerInfo,
  redshieldFootprint,
  rsFlag,
  stripMarkerBlocks,
  updateMarkerLine,
} from '../src/lib/redshieldMarker.ts'

const PROVIDER_BLOCK = `# xkeen:redshield BEGIN domain: my2.myrsv.info email: a@b.c country: LT slot: slot-1 port: 12968
# Не удаляйте строки-маркеры BEGIN/END — по ним выполняется автообновление импорта.
  redshield:
    type: file
    path: /opt/etc/mihomo/profiles/redshield.yaml
# xkeen:redshield END`

const GROUP_BLOCK = `# xkeen:redshield BEGIN
# Не удаляйте строки-маркеры BEGIN/END — по ним выполняется автообновление импорта.
  - name: RedShield
    type: selector
# xkeen:redshield END`

test('parseMarkerInfo: fields in any order', () => {
  const text = `# xkeen:redshield BEGIN port: 13000 slot: slot-9 country: DE email: x@y.z domain: d.example\n`
  assert.deepEqual(parseMarkerInfo(text), {
    domain: 'd.example',
    email: 'x@y.z',
    country: 'DE',
    slot: 'slot-9',
    port: 13000,
  })
})

test('parseMarkerInfo: bare BEGIN before provider block is skipped', () => {
  assert.deepEqual(parseMarkerInfo(`${GROUP_BLOCK}\n${PROVIDER_BLOCK}\n`), {
    domain: 'my2.myrsv.info',
    email: 'a@b.c',
    country: 'LT',
    slot: 'slot-1',
    port: 12968,
  })
  assert.equal(parseMarkerInfo(GROUP_BLOCK), null)
  assert.equal(parseMarkerInfo('proxy-groups:\n  - name: PROXY\n'), null)
})

test('parseMarkerInfo: unclosed BEGIN without END is still parsed', () => {
  const unclosed = PROVIDER_BLOCK.replace('\n# xkeen:redshield END', '')
  assert.equal(parseMarkerInfo(unclosed)?.slot, 'slot-1')
})

test('markerBegin: whitespace in email/domain does not break the line', () => {
  assert.equal(
    markerBegin({ domain: ' d.example ', email: ' a b@c.d ', country: 'LT', slot: 's1', port: 12968 }),
    '# xkeen:redshield BEGIN domain: d.example email: ab@c.d country: LT slot: s1 port: 12968'
  )
})

test('stripMarkerBlocks: removes closed blocks', () => {
  const text = `mixed-port: 7890\n\nproxy-groups:\n  - name: PROXY\n    type: select\n\n${PROVIDER_BLOCK}\n${GROUP_BLOCK}\n\nrules:\n  - MATCH,PROXY\n`
  const out = stripMarkerBlocks(text, 'redshield')
  assert.ok(!out.includes('xkeen:redshield'))
  assert.ok(!out.includes('redshield:'))
  assert.ok(out.includes('mixed-port: 7890'))
  assert.ok(out.includes('- MATCH,PROXY'))
})

test('stripMarkerBlocks: removes unclosed BEGIN block up to next top-level key', () => {
  const unclosed = PROVIDER_BLOCK.replace('\n# xkeen:redshield END', '')
  const text = `mixed-port: 7890\n\n${unclosed}\nrules:\n  - MATCH,PROXY\n`
  const out = stripMarkerBlocks(text)
  assert.ok(!out.includes('xkeen:redshield'))
  assert.ok(!out.includes('type: file'))
  assert.ok(out.includes('mixed-port: 7890'))
  assert.ok(out.includes('rules:\n  - MATCH,PROXY'))
})

test('redshieldFootprint: sees unclosed BEGIN without END', () => {
  const unclosed = PROVIDER_BLOCK.replace('\n# xkeen:redshield END', '')
  assert.deepEqual(redshieldFootprint(unclosed), {
    present: true,
    nodeCount: 0,
    groupCount: 0,
    providerPath: '/opt/etc/mihomo/profiles/redshield.yaml',
  })
  assert.equal(redshieldFootprint('mixed-port: 7890\n').present, false)
})

test('insertTopLevelBlock: creates missing section and inserts into existing one at end', () => {
  const created = insertTopLevelBlock('mixed-port: 7890\n', 'proxy-providers', '  p:\n    type: file', 'end')
  assert.equal(created, 'mixed-port: 7890\nproxy-providers:\n  p:\n    type: file\n')

  const existing = 'proxy-providers:\n  a:\n    type: file\n\nrules:\n  - MATCH,PROXY\n'
  const inserted = insertTopLevelBlock(existing, 'proxy-providers', '  b:\n    type: file', 'end')
  assert.ok(inserted.includes('  b:\n    type: file\n\nrules:'))
  assert.ok(inserted.indexOf('  b:') > inserted.indexOf('  a:'))
  assert.ok(inserted.indexOf('  b:') < inserted.indexOf('rules:'))
})

test('updateMarkerLine: replaces the whole line, leaves bare BEGIN and body intact', () => {
  const text = `${GROUP_BLOCK}\n${PROVIDER_BLOCK.replace('port: 12968', 'port: 12968 trailing-junk extra: 1')}\n`
  const out = updateMarkerLine(text, { domain: 'd2.example', email: 'n@e.w', country: 'FI', slot: 'slot-2', port: 13000 })
  const lines = out.split('\n')
  // голый BEGIN селектор-группы не тронут
  assert.equal(lines[0], '# xkeen:redshield BEGIN')
  // вся строка маркера провайдера заменена, хвосты/старые поля не остались
  const begin = lines.find((l) => l.includes('email:'))
  assert.equal(begin, '# xkeen:redshield BEGIN domain: d2.example email: n@e.w country: FI slot: slot-2 port: 13000')
  assert.ok(!out.includes('trailing-junk'))
  assert.ok(!out.includes('slot-1'))
  // тело блока на месте
  assert.ok(out.includes('path: /opt/etc/mihomo/profiles/redshield.yaml'))
})

test('updateMarkerLine: no marker line -> text unchanged', () => {
  const text = 'mixed-port: 7890\n'
  assert.equal(updateMarkerLine(text, { domain: 'd', email: 'e', slot: 's', port: 1 }), text)
})

test('rsFlag: prefers API eflag over code derivation (city codes)', () => {
  assert.equal(rsFlag({ code: 'FRA', flag: '🇩🇪' }), '🇩🇪')
  assert.equal(rsFlag({ code: 'STM', flag: '🇸🇪' }), '🇸🇪')
  assert.equal(rsFlag({ code: 'AMS', flag: '🇳🇱' }), '🇳🇱')
})

test('rsFlag: falls back to ISO code derivation', () => {
  assert.equal(rsFlag({ code: 'LT' }), '🇱🇹')
  assert.equal(rsFlag({ code: 'de' }), '🇩🇪')
  assert.equal(rsFlag({ code: 'FIN' }), '🇫🇮') // первые две буквы — ISO
  assert.equal(rsFlag(null), '')
  assert.equal(rsFlag(undefined), '')
})
