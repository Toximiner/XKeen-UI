/**
 * Node-тесты чистых выкладок тумблеров RedShield (формула alt_hosts_flag и
 * плашка «настройки изменены»). Запуск: node tests/redshield-prefs.test.mjs
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { RS_DEFAULT_HOST_PREFS, altHostsFlag, settingsDirtyFor } from '../src/lib/redshieldPrefs.ts'

const prefs = (o = {}) => ({ alt: false, additional: false, ad: false, tracker: false, malware: false, ...o })

test('altHostsFlag: все выкл → 0 (обычный superbhost-хост)', () => {
  assert.equal(altHostsFlag(prefs()), 0)
})

test('altHostsFlag: только «Альтернативные хосты» → 1 (маскирующийся поддомен)', () => {
  assert.equal(altHostsFlag(prefs({ alt: true })), 1)
})

test('altHostsFlag: + «Дополнительные» → 2 (доп. фронтинг-домены)', () => {
  assert.equal(altHostsFlag(prefs({ alt: true, additional: true })), 2)
})

test('altHostsFlag: «Дополнительные» без «Альтернативных» игнорируется → 0', () => {
  assert.equal(altHostsFlag(prefs({ additional: true })), 0)
})

test('settingsDirtyFor: нет слота в маркере (нода не импортирована) → не грязно', () => {
  assert.equal(settingsDirtyFor(undefined, prefs({ ad: true }), null), false)
})

test('settingsDirtyFor: запись применённых совпадает с тумблерами → не грязно', () => {
  const p = prefs({ alt: true, ad: true })
  assert.equal(settingsDirtyFor('slot-1', p, { slot: 'slot-1', prefs: p }), false)
})

test('settingsDirtyFor: запись относится к другому слоту, тумблеры = дефолты → не грязно', () => {
  assert.equal(settingsDirtyFor('slot-2', prefs({ alt: true }), { slot: 'slot-1', prefs: prefs() }), false)
})

test('settingsDirtyFor: нода без записи выпущена по дефолтам, тумблеры = дефолты → не грязно (регресс ложной плашки)', () => {
  assert.equal(settingsDirtyFor('slot-1', RS_DEFAULT_HOST_PREFS, null), false)
})

test('settingsDirtyFor: нода без записи, включён флаг 2 → грязно', () => {
  assert.equal(settingsDirtyFor('slot-1', prefs({ alt: true, additional: true }), null), true)
})

test('settingsDirtyFor: применены фильтры, в панели выключены → грязно', () => {
  const applied = prefs({ alt: true, ad: true, tracker: true })
  assert.equal(settingsDirtyFor('slot-1', prefs({ alt: true }), { slot: 'slot-1', prefs: applied }), true)
})

test('settingsDirtyFor: применён флаг 1, в панели «Альтернативные» выключены (legacy) → грязно', () => {
  assert.equal(settingsDirtyFor('slot-1', prefs(), { slot: 'slot-1', prefs: prefs({ alt: true }) }), true)
})

test('settingsDirtyFor: порядок ключей в записи localStorage не важен', () => {
  const shuffled = { malware: false, tracker: false, ad: false, additional: false, alt: true }
  assert.equal(settingsDirtyFor('slot-1', prefs({ alt: true }), { slot: 'slot-1', prefs: shuffled }), false)
})
