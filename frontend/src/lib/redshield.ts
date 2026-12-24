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
import { MARKER_END, MARKER_PREFIX, MARKER_WARN, markerBegin, rsFlag, stripMarkerBlocks, type MarkerInfo } from './redshieldMarker'

export {
  addProviderToUseList,
  countryFlag,
  insertTopLevelBlock,
  MARKER_BLOCK_REGEX,
  MARKER_END,
  MARKER_PREFIX,
  MARKER_WARN,
  markerBegin,
  markerBlocks,
  type MarkerInfo,
  parseMarkerInfo,
  redshieldFootprint,
  type RedShieldFootprint,
  replaceMarkerBlocks,
  rsFlag,
  stripMarkerBlocks,
  updateMarkerLine,
  USE_LINE_MARKER,
} from './redshieldMarker'

// ---------- Типы (зеркалят ответы backend /api/redshield/*) ----------

export interface RsCountryMeta {
  code: string
  name: string
  host: string
  img: string
  /** Готовый флаг от API (`eflag`); код локации может быть не ISO (AMS/STM/PRA/FRA). */
  flag?: string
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
export const STUB_MODE = false

/** STUB-only счётчик занятых слотов: живёт в localStorage браузера, чтобы
 *  rsList/rsConfig/rsRemove давали одинаковый used_keys до и после F5
 *  (константа STUB_LIST.used_keys давала 2 после перезагрузки при 1 до неё).
 *  Импорт создаёт слот (+1), удаление освобождает (−1), перевыпуск/переключение
 *  с replaceSlotId — ноль (старый слот уходит вместе с новым). */
const STUB_USED_KEYS = 'redshield-stub-used-keys'

function stubUsedKeys(): number {
  try {
    const raw = localStorage.getItem(STUB_USED_KEYS)
    if (raw !== null) {
      const v = Number(raw)
      if (Number.isFinite(v) && v >= 0) return v
    }
  } catch {
    // localStorage недоступен — базовое значение фабрикатора
  }

  return STUB_LIST.used_keys
}

function setStubUsedKeys(next: number): number {
  const clamped = Math.max(0, Math.min(STUB_LIST.max_keys, next))
  try {
    localStorage.setItem(STUB_USED_KEYS, String(clamped))
  } catch {
    // приватный режим — счётчик живёт до перезагрузки вкладки
  }

  return clamped
}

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
      used_keys: stubUsedKeys(),
      ports: [...STUB_LIST.ports],
      default_port: STUB_LIST.default_port,
      countries: STUB_LIST.countries.map((x) => ({ ...x })),
    }
  }

  const list = await postJson<RsListResult>('/api/redshield/list', {
    ...c,
    token: auth?.token,
    domain: auth?.domain || c.domain.trim() || undefined,
  })
  // Защита от кривого 200 (неожиданная схема): лучше понятная ошибка, чем падение панели на countries.
  if (!Array.isArray(list?.countries)) throw new Error('Неожиданный формат ответа списка стран.')

  return list
}

/** Конфиг страны: POST /awg3/ (создать слот) → POST /awg3/dl/2 (забрать .conf).
 *  Слот остаётся занятым — освобождается только rsRemove. replaceSlotId — старый
 *  слот той же страны при перевыпуске («Обновить»): backend удалит его после успеха. */
import { altHostsFlag, type RsHostPrefs } from './redshieldPrefs'

export { altHostsFlag, type RsHostPrefs }

export async function rsConfig(
  c: RedShieldCreds,
  auth: RsAuth,
  code: string,
  port: number,
  replaceSlotId?: string,
  altHostsFlag: 0 | 1 | 2 = 1,
  filters: { malware: boolean; ad: boolean; tracker: boolean } = { malware: false, ad: false, tracker: false }
): Promise<RsConfigResult> {
  if (STUB_MODE) {
    await delay(1100)
    const meta = STUB_LIST.countries.find((x) => x.code === code)
    if (!meta) throw new Error(`Прототип: нет страны ${code}`)

    return {
      auth,
      used_keys: replaceSlotId ? stubUsedKeys() : setStubUsedKeys(stubUsedKeys() + 1),
      slot_id: `stub-slot-${code}-${Date.now()}`,
      port,
      ini: stubConf(code, port),
    }
  }

  const conf = await postJson<RsConfigResult>('/api/redshield/config', {
    ...c,
    token: auth.token,
    domain: auth.domain,
    code,
    port,
    replace_slot_id: replaceSlotId,
    alt_hosts_flag: altHostsFlag,
    malware: filters.malware,
    ad: filters.ad,
    tracker: filters.tracker,
  })
  // Защита от кривого 200: без слота/конфа импорт продолжать нельзя — пасть с внятной ошибкой.
  if (!conf?.auth?.token || typeof conf.slot_id !== 'string' || typeof conf.ini !== 'string') {
    throw new Error('Неожиданный формат ответа конфига ноды.')
  }

  return conf
}

/** Убрать страну: DELETE /awg3/{id} (слот освобождается, нода уходит из профиля). */
export async function rsRemove(c: RedShieldCreds, auth: RsAuth, slotId: string): Promise<{ used_keys: number }> {
  if (STUB_MODE) {
    await delay(500)

    return { used_keys: setStubUsedKeys(stubUsedKeys() - 1) }
  }

  return postJson<{ used_keys: number }>('/api/redshield/config-remove', { ...c, token: auth.token, domain: auth.domain, slot_id: slotId })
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
  country: { code: string; name: string; flag?: string }
  ini: string
  filePath: string
}): BuiltBlocks {
  let baseText = findConfigText()
  if (baseText.includes(MARKER_PREFIX)) baseText = stripMarkerBlocks(baseText)
  const taken = new Set(listMihomoTakenNames(baseText))

  const flag = rsFlag(args.country)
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
