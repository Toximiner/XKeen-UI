/**
 * Общая логика утилиты «Импорт RedShield» и вкладки «RedShield»: маркеры импорта
 * в config.yaml, сборка mihomo-блоков, запросы к API кабинета RedShield
 * (минимальный бюджет: список = 1 GET, страна = create + dl/2, удаление = 1 DELETE).
 *
 * Отличия от Amnezia Premium (docs/redshield-import.md):
 * - вход логином/паролем кабинета (не vpn://-ключ); креды живут только в
 *   localStorage браузера — в config.yaml попадают email/domain без пароля;
 * - слот RedShield держится занятым, пока конфиг в профиле: слот освобождается
 *   только явным «убрать страну» (после DELETE /awg3/{id} ключ аннулируется).
 * Каркас (маркеры/сборка блоков) повторяет amneziaPremium.ts со своим префиксом
 * маркеров, чтобы следы двух импортов в config.yaml не пересекались.
 */
import { convertToMihomo, parseAmneziaConfig } from '@/lib/amnezia'
import { listMihomoTakenNames } from '@/lib/mihomoReplace'
import { getAppState } from '@/lib/store'
import * as jsyaml from 'js-yaml'
import { STUB_LIST, stubConf } from '@/lib/redshieldStubs'

// ---------- Типы (зеркалят ответы backend /api/redshield/*) ----------

export interface RsCountryMeta {
  code: string
  name: string
  host: string
  img: string
}

export interface RsListResult {
  domain: string
  paid_till: string | null
  max_keys: number
  used_keys: number
  ports: number[]
  default_port: number
  countries: RsCountryMeta[]
}

export interface RsAuth {
  /** Базовый домен кабинета, выбранный backend (ручной/авто-разведка). */
  domain: string
  /** Bearer-токен сессии; протухание (401) backend переживает сам — перелогин. */
  token: string
}

export interface RsLoginResult extends RsAuth {
  paid_till: string | null
}

export interface RsConfigResult {
  auth: RsAuth
  used_keys: number
  /** id слота awg3 — по нему «убрать страну» делает DELETE /awg3/{id}. */
  slot_id: string
  port: number
  /** ini — текст .conf AWG 3.1 из dl/2. */
  ini: string
}

// ---------- Минимизация запросов (см. «не бомбить API» в дизайне) ----------

/** Пауза между действиями к API RedShield: один клик = один запрос-залп.
 *  Тот же смысл, что у Amnezia Premium: защита сервиса не любит частые обращения. */
export const FETCH_COOLDOWN_MS = 4_500

let nextFetchAt = 0

export function cooldownLeftMs(): number {
  return Math.max(0, nextFetchAt - Date.now())
}

/** Бронирует запрос к API (кулдаун). false — ещё рано. */
export function acquireFetchSlot(): boolean {
  if (Date.now() < nextFetchAt) return false
  nextFetchAt = Date.now() + FETCH_COOLDOWN_MS

  return true
}

// ---------- Локальный кэш списка стран (файл на устройстве) ----------
// Ключ кэша — email входа. Панель открывается без обращения к API, кэш переживает
// F5 и работает из любого браузера. Обновление списка — только явное действие.

export interface ListCacheEntry {
  key: string
  fetchedAt: number
  list: RsListResult
}

export async function fetchListCache(key: string): Promise<ListCacheEntry | null> {
  try {
    const res = await fetch('/api/redshield/list-cache')
    if (!res.ok) return null
    const parsed = (await res.json()) as ListCacheEntry
    if (parsed.key !== key || !Array.isArray(parsed.list?.countries) || parsed.list.countries.length === 0) return null

    return parsed
  } catch {
    return null
  }
}

export async function saveListCache(key: string, list: RsListResult): Promise<void> {
  try {
    const entry: ListCacheEntry = { key, fetchedAt: Date.now(), list }
    await fetch('/api/redshield/list-cache', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(entry),
    })
  } catch {
    // кэш недоступен — не критично, панель работает от данных в памяти
  }
}

// ---------- Прототип: заглушка вместо сети ----------

/** true — ответы API берутся из redshieldStubs (данные живого пробника 22.12.2026),
 *  review панели в dev-сервере без backend-части. Для работы = false. */
export const STUB_MODE = true

function delay(ms: number) {
  return new Promise((resolve) => setTimeout(resolve, ms))
}

async function postJson<T>(url: string, body: unknown): Promise<T> {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
  const data = (await res.json().catch(() => null)) as { error?: string } | T | null
  if (!res.ok) throw new Error((data as { error?: string } | null)?.error ?? `Ошибка RedShield (HTTP ${res.status})`)

  return data as T
}

// ---------- Запросы к API ----------

export interface RedShieldCreds {
  /** Пусто — авто-разведка домена на backend (цепочка из docs/redshield-import.md). */
  domain: string
  email: string
  password: string
  token?: string
}

/** Вход в кабинет: ALTCHA PoW решает backend. 1 POST (кроме перелогина после 401). */
export async function rsLogin(c: RedShieldCreds): Promise<RsLoginResult> {
  if (STUB_MODE) {
    await delay(700)
    if (c.password.trim() === 'bad') throw new Error('Не удалось войти — проверь email и пароль.')

    return { domain: c.domain.trim() || STUB_LIST.domain, token: `stub-token-${Date.now()}`, paid_till: STUB_LIST.paid_till }
  }

  return postJson<RsLoginResult>('/api/redshield/login', { domain: c.domain.trim() || undefined, email: c.email, password: c.password })
}

/** Список стран + слоты. Ровно 1 GET кабинета. */
export async function rsList(c: RedShieldCreds, auth?: RsAuth): Promise<RsListResult> {
  if (STUB_MODE) {
    await delay(600)
    if (c.password === 'stubslox' || auth?.token === 'expired') throw new Error('Сессия истекла — войди заново.')

    return {
      domain: auth?.domain ?? STUB_LIST.domain,
      paid_till: STUB_LIST.paid_till,
      max_keys: STUB_LIST.max_keys,
      used_keys: STUB_LIST.used_keys,
      ports: [...STUB_LIST.ports],
      default_port: STUB_LIST.default_port,
      countries: STUB_LIST.countries.map((x) => ({ ...x })),
    }
  }

  return postJson<RsListResult>('/api/redshield/list', { ...c, token: auth?.token, domain: auth?.domain || c.domain.trim() || undefined })
}

/** Конфиг страны: POST /awg3/ (создать слот) → POST /awg3/dl/2 (забрать .conf).
 *  Слот остаётся занятым — освобождается только rsRemove. replaceSlotId — старый
 *  слот той же страны при перевыпуске («Обновить»): backend удалит его после успеха. */
export async function rsConfig(
  c: RedShieldCreds,
  auth: RsAuth,
  code: string,
  port: number,
  replaceSlotId?: string
): Promise<RsConfigResult> {
  if (STUB_MODE) {
    await delay(1100)
    const meta = STUB_LIST.countries.find((x) => x.code === code)
    if (!meta) throw new Error(`Прототип: нет страны ${code}`)

    return {
      auth,
      used_keys: STUB_LIST.used_keys,
      slot_id: `stub-slot-${code}-${Date.now()}`,
      port,
      ini: stubConf(code, port),
    }
  }

  return postJson<RsConfigResult>('/api/redshield/config', {
    ...c,
    token: auth.token,
    domain: auth.domain,
    code,
    port,
    replace_slot_id: replaceSlotId,
  })
}

/** Убрать страну: DELETE /awg3/{id} (слот освобождается, нода уходит из профиля). */
export async function rsRemove(c: RedShieldCreds, auth: RsAuth, slotId: string): Promise<{ used_keys: number }> {
  if (STUB_MODE) {
    await delay(500)

    return { used_keys: Math.max(0, STUB_LIST.used_keys - 1) }
  }

  return postJson<{ used_keys: number }>('/api/redshield/config-remove', { ...c, token: auth.token, domain: auth.domain, slot_id: slotId })
}

// ---------- Маркеры импорта в config.yaml ----------

export const MARKER_PREFIX = '# xkeen:redshield'
export const MARKER_END = `${MARKER_PREFIX} END`
export const MARKER_WARN = '# Не удаляйте строки-маркеры BEGIN/END — по ним выполняется автообновление импорта.'

/** Концевой маркер строки провайдера в `use:` группы — идемпотентность и удаление. */
export const USE_LINE_MARKER = '# xkeen:redshield use'

export interface MarkerInfo {
  domain: string | null
  email: string | null
  country: string | null
  slot: string | null
  port: number | null
}

/** BEGIN-строка: domain/email/country/slot/port. Пароля в конфиге нет и не будет. */
const MARKER_KEY_LINE =
  /[ \t]*# xkeen:redshield BEGIN(?: domain: (\S+))?(?: email: (\S+))?(?: country: (\S+))?(?: slot: (\S+))?(?: port: (\d+))?/

export function parseMarkerInfo(text: string): MarkerInfo | null {
  const m = text.match(MARKER_KEY_LINE)
  if (!m) return null

  return { domain: m[1] ?? null, email: m[2] ?? null, country: m[3] ?? null, slot: m[4] ?? null, port: m[5] ? Number(m[5]) : null }
}

export function markerBegin(info: Partial<MarkerInfo>): string {
  let line = `${MARKER_PREFIX} BEGIN`
  if (info.domain) line += ` domain: ${info.domain}`
  if (info.email) line += ` email: ${info.email}`
  if (info.country) line += ` country: ${info.country}`
  if (info.slot) line += ` slot: ${info.slot}`
  if (info.port) line += ` port: ${info.port}`

  return line
}

export const MARKER_BLOCK_REGEX = /[ \t]*# xkeen:redshield BEGIN[^\n]*\n(?:.*\n)*?[ \t]*# xkeen:redshield END/g

export function markerBlocks(text: string): string[] {
  return text.match(MARKER_BLOCK_REGEX) ?? []
}

export function replaceMarkerBlocks(text: string, blocks: { provider?: string; group?: string }): string {
  return text.replace(MARKER_BLOCK_REGEX, (match) => {
    if (match.includes('type: file') && blocks.provider) return blocks.provider
    if (match.includes('type: selector') && blocks.group) return blocks.group

    return match
  })
}

/** Убирает все следы импорта RedShield (блоки, use-строки, висячие заголовки).
 *  Симметрично stripMarkerBlocks из amneziaPremium — со своими маркерами. */
export function stripMarkerBlocks(text: string, providerName?: string): string {
  let lines = text
    .replace(MARKER_BLOCK_REGEX, '')
    .split('\n')
    .filter((line) => !line.trimEnd().endsWith(USE_LINE_MARKER))

  if (providerName) {
    const re = new RegExp(`^\\s*-\\s*['"]?${providerName}['"]?\\s*(?:#.*)?$`)
    lines = lines.filter((line) => !re.test(line))
  }

  const sectionStart = lines.findIndex((l) => /^proxy-groups:\s*$/.test(l))
  if (sectionStart >= 0) {
    let sectionEnd = lines.length
    for (let i = sectionStart + 1; i < lines.length; i++) {
      if (/^\S/.test(lines[i])) {
        sectionEnd = i
        break
      }
    }
    const useIndexes: number[] = []
    for (let i = sectionStart + 1; i < sectionEnd; i++) {
      if (/^\s*use:\s*(?:#.*)?$/.test(lines[i])) useIndexes.push(i)
    }
    for (const u of useIndexes.reverse()) {
      const useIndent = lines[u].match(/^\s*/)?.[0].length ?? 0
      let hasItems = false
      for (let i = u + 1; i < sectionEnd; i++) {
        const t = lines[i].trim()
        if (t === '' || t.startsWith('#')) continue
        if (/^(\s*)-/.test(lines[i]) && (lines[i].match(/^\s*/)?.[0].length ?? 0) > useIndent) hasItems = true
        break
      }
      if (!hasItems) lines.splice(u, 1)
    }
  }

  const i = lines.findIndex((l) => /^proxy-providers:\s*$/.test(l))
  if (i >= 0) {
    let j = i + 1
    while (j < lines.length && (lines[j].trim() === '' || lines[j].trimStart().startsWith('#'))) j++
    if (j >= lines.length || /^\S/.test(lines[j])) lines.splice(i, 1)
  }

  return lines.join('\n')
}

/** Провайдер в `use:` группы PROXY (иначе первой) с меткой своей строки.
 *  Симметрично addProviderToUseList из amneziaPremium. */
export function addProviderToUseList(text: string, providerName: string): string | null {
  const lines = text.split('\n')
  const sectionStart = lines.findIndex((l) => /^proxy-groups:\s*$/.test(l))
  if (sectionStart < 0) return null

  let sectionEnd = lines.length
  for (let i = sectionStart + 1; i < lines.length; i++) {
    if (/^\S/.test(lines[i])) {
      sectionEnd = i
      break
    }
  }

  const nameLines: Array<{ i: number; indent: number }> = []
  for (let i = sectionStart + 1; i < sectionEnd; i++) {
    const m = lines[i].match(/^(\s*)-\s+name:/)
    if (m) nameLines.push({ i, indent: m[1].length })
  }
  if (nameLines.length === 0) return null
  const topIndent = Math.min(...nameLines.map((g) => g.indent))
  const groupStarts = nameLines.filter((g) => g.indent === topIndent).map((g) => g.i)
  const targetStart = groupStarts.find((i) => /^(\s*)-\s+name:\s*['"]?PROXY['"]?\s*(?:#.*)?$/i.test(lines[i])) ?? groupStarts[0]

  let groupEnd = sectionEnd
  for (let i = targetStart + 1; i < sectionEnd; i++) {
    const m = lines[i].match(/^(\s*)-\s+name:/)
    if (m && m[1].length <= topIndent) {
      groupEnd = i
      break
    }
  }

  let useIdx = -1
  let useIndent = 0
  for (let i = targetStart + 1; i < groupEnd; i++) {
    const m = lines[i].match(/^(\s*)use:\s*(?:#.*)?$/)
    if (m && m[1].length > topIndent) {
      useIdx = i
      useIndent = m[1].length
      break
    }
  }

  if (useIdx >= 0) {
    let insertAfter = useIdx
    let itemIndent = useIndent + 2
    for (let i = useIdx + 1; i < groupEnd; i++) {
      const t = lines[i].trim()
      if (t === '' || t.startsWith('#')) continue
      const m = lines[i].match(/^(\s*)-\s+(.+)$/)
      if (!m || m[1].length <= topIndent) break
      const name = m[2]
        .trim()
        .replace(/^['"]|['"]$/g, '')
        .replace(/\s+#.*$/, '')
        .trim()
      if (name === providerName) {
        if (!lines[i].trimEnd().endsWith(USE_LINE_MARKER)) {
          lines[i] = `${lines[i].trimEnd()}  ${USE_LINE_MARKER}`

          return lines.join('\n')
        }

        return text
      }
      insertAfter = i
      itemIndent = m[1].length
    }
    lines.splice(insertAfter + 1, 0, `${' '.repeat(itemIndent)}- ${providerName}  ${USE_LINE_MARKER}`)

    return lines.join('\n')
  }

  let propIndent = topIndent + 2
  for (let i = targetStart + 1; i < groupEnd; i++) {
    const t = lines[i].trim()
    if (t === '' || t.startsWith('#') || t.startsWith('-')) continue
    propIndent = lines[i].length - lines[i].trimStart().length
    break
  }
  let insertAfter = targetStart
  for (let i = targetStart + 1; i < groupEnd; i++) {
    if (/^\s*type:/.test(lines[i])) {
      insertAfter = i
      break
    }
  }
  lines.splice(insertAfter + 1, 0, `${' '.repeat(propIndent)}use:`, `${' '.repeat(propIndent + 2)}- ${providerName}  ${USE_LINE_MARKER}`)

  return lines.join('\n')
}

/** Вставка блока в топ-уровневую секцию (симметрично amneziaPremium.insertTopLevelBlock). */
export function insertTopLevelBlock(text: string, sectionKey: string, blockText: string, position: 'start' | 'end'): string {
  const m = text.match(new RegExp(`^${sectionKey}:(.*)$`, 'm'))

  if (!m) {
    const sep = text === '' || text.endsWith('\n') ? '' : '\n'

    return `${text}${sep}${sectionKey}:\n${blockText}\n`
  }

  const inline = (m[1] ?? '').trim()
  if (inline !== '' && inline !== '[]' && inline !== 'null' && inline !== '~') return text

  const index = m.index ?? 0
  const header = `${sectionKey}:`
  const normalized = `${text.slice(0, index)}${header}${text.slice(index + m[0].length)}`
  const headEnd = index + header.length

  if (position === 'start') {
    return `${normalized.slice(0, headEnd)}\n${blockText}\n${normalized.slice(headEnd)}`
  }

  const rest = normalized.slice(headEnd)
  const nextKey = rest.search(/^[a-zA-Z0-9_-]+:/m)
  const insertAt = nextKey === -1 ? rest.length : nextKey
  const pre = rest.slice(0, insertAt)
  const trimmed = pre.replace(/\n+$/, '')
  const blank = pre.length - trimmed.length >= 2 ? '\n' : ''

  return `${normalized.slice(0, headEnd)}${trimmed}\n${blockText}\n${blank}${rest.slice(insertAt)}`
}

/** Все следы импорта RedShield в config.yaml. */
export interface RedShieldFootprint {
  present: boolean
  nodeCount: number
  groupCount: number
  providerPath: string | null
}

export function redshieldFootprint(text: string): RedShieldFootprint {
  const blocks = markerBlocks(text)
  const providerBlock = blocks.find((b) => b.includes('type: file'))

  return {
    present: blocks.length > 0,
    nodeCount: blocks.filter((b) => b.includes('type: wireguard')).length,
    groupCount: blocks.filter((b) => b.includes('type: selector')).length,
    providerPath: providerBlock?.match(/path: ([^\n]+)/)?.[1]?.trim() ?? null,
  }
}

/** Обновляет BEGIN-строку (domain/email/country/slot/port), тело блоков не трогает. */
export function updateMarkerLine(text: string, info: Partial<MarkerInfo>): string {
  return text.replace(MARKER_KEY_LINE, markerBegin(info))
}

// ---------- Доступ к config.yaml ----------

export function findConfigText(): string {
  const { configs } = getAppState()
  const idx = configs.findIndex((c) => c.file.endsWith('/config.yaml') || c.file === 'config.yaml')

  return idx >= 0 ? configs[idx].content : ''
}

// ---------- Имена ----------

export const DEFAULT_NODE_FILE = '/opt/etc/mihomo/profiles/redshield.yaml'
export const IMPORT_NAME = 'RedShield'

export function providerNameFromPath(path: string): string {
  const base = path.split('/').pop() ?? ''
  const name = base
    .replace(/\.(ya?ml)$/i, '')
    .replace(/[^A-Za-z0-9_-]+/g, '-')
    .replace(/^-+|-+$/g, '')

  return name || 'redshield'
}

export function countryFlag(code: string): string {
  const c = code.trim().slice(0, 2).toUpperCase()
  if (!/^[A-Z]{2}$/.test(c)) return ''

  return c
    .split('')
    .map((ch) => String.fromCodePoint(127397 + ch.charCodeAt(0)))
    .join('')
}

export function uniqueName(want: string, taken: Set<string>): string {
  if (!taken.has(want)) return want

  for (let i = 2; ; i++) {
    const candidate = `${want}_${i}`
    if (!taken.has(candidate)) return candidate
  }
}

// ---------- Сборка блоков для одной страны ----------

export interface BuiltBlocks {
  group: string
  provider: string
  fileContent: string
  filePath: string
  nodeName: string
  groupName: string
  providerName: string
}

/** Блоки mihomo для одной активной страны: файл с нодой + провайдер + селектор.
 *  Нода — в отдельном файле proxy-provider (config.yaml не раздувается, файл
 *  правится прямо из вкладки). Имена стабильны: свои старые блоки исключаются из учёта. */
export function buildBlocks(args: {
  marker: Partial<MarkerInfo>
  country: { code: string; name: string }
  ini: string
  filePath: string
}): BuiltBlocks {
  let baseText = findConfigText()
  if (baseText.includes(MARKER_PREFIX)) baseText = stripMarkerBlocks(baseText)
  const taken = new Set(listMihomoTakenNames(baseText))

  const flag = countryFlag(args.country.code)
  const nodeName = uniqueName(`${flag} ${IMPORT_NAME} · ${args.country.name}`, taken)
  taken.add(nodeName)
  const groupName = uniqueName(IMPORT_NAME, taken)

  const node = convertToMihomo(parseAmneziaConfig(args.ini), nodeName).trimEnd()
  const begin = markerBegin(args.marker)
  const file = args.filePath.trim() || DEFAULT_NODE_FILE
  const providerName = providerNameFromPath(file)
  const providerRaw = jsyaml
    .dump(
      {
        [providerName]: {
          type: 'file',
          path: file,
          // health-check выключен: фоновые проверки — лишний трафик от «небраузерного» клиента.
          'health-check': { enable: false, url: 'http://www.gstatic.com/generate_204' },
          override: { udp: true },
        },
      },
      { noRefs: true, lineWidth: -1 }
    )
    .split('\n')
    .map((l) => (l ? `  ${l}` : l))
    .join('\n')
    .trimEnd()
  const groupRaw = jsyaml
    .dump([{ name: groupName, type: 'selector', use: [providerName] }], { noRefs: true, lineWidth: -1 })
    .split('\n')
    .map((l) => (l ? `  ${l}` : l))
    .join('\n')
    .trimEnd()

  return {
    group: `${MARKER_PREFIX} BEGIN\n${MARKER_WARN}\n${groupRaw}\n${MARKER_END}`,
    provider: `${begin}\n${MARKER_WARN}\n${providerRaw}\n${MARKER_END}`,
    fileContent: `proxies:\n${node}\n`,
    filePath: file,
    nodeName,
    groupName,
    providerName,
  }
}
