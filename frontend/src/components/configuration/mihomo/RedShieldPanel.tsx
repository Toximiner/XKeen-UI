/**
 * Вкладка RedShield — «Панель управления» (концепция v2, docs/redshield-mockups/v2-hero-*.html):
 * hero-полоса состояния вместо секций «Аккаунт»+«Текущая страна», одна секция «Страны»
 * вместо «Импорт»+«Страны», сворачиваемый редактор файла после стран, состояния первого
 * класса: деградация домена, «управление приостановлено», «слот висит в кабинете»,
 * кулдаун inline. Грамматика CTA зафиксирована без падежей: «Переключить: <им.п.>»,
 * «Импортировать <флаг> <страна> · займёт слот (X/M)».
 */
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '@/components/ui/alert-dialog'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Switch } from '@/components/ui/switch'
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from '@/components/ui/tooltip'
import { RadioGroup, RadioGroupItem } from '@/components/ui/radio-group'
import {
  IconAlertTriangle,
  IconArrowRight,
  IconChevronDown,
  IconChevronRight,
  IconLoader,
  IconLogin,
  IconLogout,
  IconPlus,
  IconRefresh,
  IconRestore,
  IconSearch,
  IconStar,
  IconStarFilled,
  IconTrash,
  IconX,
} from '@tabler/icons-react'
import { Suspense, useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { parseDocument } from 'yaml'
import type { Config } from '@/lib/types'
import { cn } from '@/lib/utils'
import { lazyLoad } from '@/lib/loader'
import type { CodeMirrorRef } from '@/components/configuration/CodeMirror'
import {
  acquireFetchSlot,
  addProviderToUseList,
  altHostsFlag,
  buildBlocks,
  cooldownLeftMs,
  countryFlag,
  DEFAULT_NODE_FILE,
  fetchListCache,
  findConfigText,
  insertTopLevelBlock,
  MARKER_BLOCK_REGEX,
  MARKER_PREFIX,
  markerBlocks,
  parseMarkerInfo,
  providerNameFromPath,
  replaceMarkerBlocks,
  rsConfig,
  rsFlag,
  type RsHostPrefs,
  rsList,
  rsLogin,
  rsRemove,
  saveListCache,
  STUB_MODE,
  stripMarkerBlocks,
  updateMarkerLine,
  type BuiltBlocks,
  type RsAuth,
  type RsCountryMeta,
  type RsListResult,
} from '@/lib/redshield'
import { settingsDirtyFor } from '@/lib/redshieldPrefs'

const CodeMirrorEditorLazy = lazyLoad(() => import('@/components/configuration/CodeMirror'), 'CodeMirrorEditor')

interface Props {
  configs: Config[]
  isRunning: boolean
  /** Полностью заменить текст config.yaml (in-place замена/добавление блоков). */
  onReplaceConfigText: (content: string) => void
  /** Провайдер-файл сохранён на диск — синхронизируем стор (content = savedContent, isDirty = false). */
  onConfigSaved: (file: string, content: string) => void
  /** После успешного действия записать обновлённый config.yaml на устройство (автосохранение). */
  onPersistConfig?: () => void | Promise<void>
  /** Файл провайдера удалён на устройстве — убираем его из стора (список конфигов). */
  onRemoveConfigFile?: (file: string) => void
  showToast: (msg: string, type?: 'success' | 'error' | 'warning') => void
}

/** Полный текст под «подробнее» раскрытого дисклеймера (п.J: одна amber-строка на экране). */
const FULL_DISCLAIMER =
  'Данный функционал не является продуктом RedShield VPN: мы не связаны с разработчиками RedShield VPN и не получаем от них ' +
  'поддержки. Кабинетный API неофициальный и может меняться (включая ротацию доменов). Вы используете его исключительно на свой ' +
  'страх и риск, вплоть до блокировки аккаунта. Адрес сервера в конфиге может меняться без уведомления — если нода перестала ' +
  'работать, нажми «Обновить ноду».'

/** Префиксы сетевой деградации кабинета (backend/src/redshield.rs) — переводят hero в оранжевое состояние. */
const DEGRADE_PREFIXES = ['Сервер RedShield недоступен', 'Не удалось определить домен кабинета']

/** Единый язык заголовков секций v2 (п.26). */
const SECTION_TITLE = 'text-xs font-semibold tracking-wider uppercase text-muted-foreground'

/** Креды кабинета — только localStorage браузера: в config.yaml попадают email/domain,
 *  пароль не записывается ни в один файл роутера. */
interface StoredCreds {
  domain: string
  email: string
  password: string
}

/** localStorage-ключи: креды (п.25 — исправленная опечатка «…» на нормальное имя) и
 *  персистентные состояния «слот висит» / «конфиг не записан» (п.6-7 review). */
const CREDS_KEY = 'redshield-accounts'
const LEGACY_CREDS_KEY = 'redshi…unts'
const LS_STUCK = 'redshield-stuck-slots'
const LS_WRITE_FAIL = 'redshield-write-fail'
const LS_HOST_PREFS = 'redshield-host-prefs'
const LS_APPLIED_PREFS = 'redshield-applied-prefs'
const LS_LAST_WRITE = 'redshield-last-write'
const LS_FAVORITES = 'redshield-favorites'

interface StuckSlot {
  slot: string
  country: string
}

/** «Конфиг не записан, слот N активен» (п.7 review): повтор ПЕРЕВЫПУСКАЕТ
 *  конфиг через rsConfig (свежий слот). Содержимое файла в localStorage НЕ
 *  храним: в нём приватные ключи (private-key/HeaderProtectionKey). */
interface WriteFail {
  email: string
  domain: string
  fileName: string
  filePath: string
  slot: string
  country: string
  port: number
}

function lsRead<T>(key: string, fallback: T): T {
  try {
    const raw = localStorage.getItem(key)

    return raw ? (JSON.parse(raw) as T) : fallback
  } catch {
    return fallback
  }
}

function lsWrite(key: string, value: unknown) {
  try {
    localStorage.setItem(key, JSON.stringify(value))
  } catch {
    // приватный режим — состояние живёт до перезагрузки вкладки
  }
}

function storeCreds(c: StoredCreds) {
  lsWrite(CREDS_KEY, c)
}

function loadCreds(): StoredCreds | null {
  try {
    const raw = localStorage.getItem(CREDS_KEY) ?? localStorage.getItem(LEGACY_CREDS_KEY)
    if (!raw) return null
    const p = JSON.parse(raw) as Partial<StoredCreds>
    if (!p?.email || !p?.password) return null

    const creds: StoredCreds = { domain: p.domain ?? '', email: p.email, password: p.password }
    // П.25: миграция чтения со старого ключа с многоточием.
    if (!localStorage.getItem(CREDS_KEY)) {
      storeCreds(creds)
      localStorage.removeItem(LEGACY_CREDS_KEY)
    }

    return creds
  } catch {
    return null
  }
}

function wipeCreds() {
  try {
    localStorage.removeItem(CREDS_KEY)
    localStorage.removeItem(LEGACY_CREDS_KEY)
  } catch {
    // не критично
  }
}

function fmtHM(ts: number): string {
  const d = new Date(ts)

  return `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`
}

function isToday(ts: number): boolean {
  const d = new Date(ts)
  const n = new Date()

  return d.getFullYear() === n.getFullYear() && d.getMonth() === n.getMonth() && d.getDate() === n.getDate()
}

/** «подписка до 30.12.2026» из ISO paid_till. */
function fmtDate(iso: string): string {
  const [y, m, d] = iso.slice(0, 10).split('-')

  return d && m && y ? `${d}.${m}.${y}` : iso.slice(0, 10)
}

function fmtWhen(ts: number): string {
  const d = new Date(ts)

  return isToday(ts)
    ? `сегодня ${fmtHM(ts)}`
    : `${String(d.getDate()).padStart(2, '0')}.${String(d.getMonth() + 1).padStart(2, '0')} ${fmtHM(ts)}`
}

function cacheLabel(ts: number): string {
  if (Date.now() - ts < 60_000) return 'только что'

  return isToday(ts) ? `из кэша · сегодня ${fmtHM(ts)}` : `из кэша · ${fmtWhen(ts)}`
}

/** Список стран: поиск + собственный скролл (sticky CTA-бар живёт над ним, в секции). */
function CountryPicker({
  countries,
  value,
  onChange,
  currentCode,
  disabled,
  stuck,
  onFreeSlot,
  freeDisabled,
}: {
  countries: RsCountryMeta[]
  value: string
  onChange: (code: string) => void
  /** Код активной страны: зелёная полоса + бейдж «текущая», radio disabled (п.D). */
  currentCode?: string | null
  /** Нет живых кредов — список только для чтения (п.9). */
  disabled?: boolean
  /** Незакрытые слоты кабинета: бейдж «слот висит» + [освободить] (п.F). */
  stuck?: StuckSlot[]
  onFreeSlot?: (slotId: string) => void
  freeDisabled?: boolean
}) {
  const [query, setQuery] = useState('')
  const [favorites, setFavorites] = useState<string[]>(() => {
    const stored = lsRead<unknown>(LS_FAVORITES, [])

    return Array.isArray(stored) ? stored.filter((c): c is string => typeof c === 'string') : []
  })
  const searchRef = useRef<HTMLInputElement>(null)

  const toggleFavorite = (code: string) => {
    setFavorites((prev) => (prev.includes(code) ? prev.filter((c) => c !== code) : [...prev, code]))
  }

  useEffect(() => {
    lsWrite(LS_FAVORITES, favorites)
  }, [favorites])

  useEffect(() => {
    setQuery('')
  }, [currentCode])

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase()
    const base = !q ? countries : countries.filter((c) => c.name.toLowerCase().includes(q) || c.code.toLowerCase().includes(q))
    // Избранные — первыми, стабильно: порядок API внутри каждой группы.
    const favSet = new Set(favorites)

    return [...base.filter((c) => favSet.has(c.code)), ...base.filter((c) => !favSet.has(c.code))]
  }, [countries, query, favorites])

  return (
    <>
      <div className="px-3 pt-2">
        <div className="relative">
          <IconSearch className="text-muted-foreground pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2" />
          <Input
            ref={searchRef}
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            placeholder="Поиск по странам…"
            aria-label="Поиск по странам"
            className={cn('h-8 pl-8 text-xs', query ? 'pr-8' : 'pr-3')}
            spellCheck={false}
          />
          {query && (
            <Button
              type="button"
              variant="ghost"
              size="icon-xs"
              aria-label="Очистить поиск"
              className="text-muted-foreground absolute top-1/2 right-1 -translate-y-1/2"
              onClick={() => {
                setQuery('')
                searchRef.current?.focus()
              }}
            >
              <IconX className="size-3.5" />
            </Button>
          )}
        </div>
      </div>

      <div className="m-3 max-h-72 scrollbar-thin overflow-y-auto rounded-md">
        <RadioGroup value={value} onValueChange={onChange} className="gap-0">
          {filtered.map((c) => {
            const isCurrent = c.code === currentCode
            const isSelected = c.code === value && value !== '' && value !== currentCode
            const flag = rsFlag(c)
            const stuckHere = (stuck ?? []).filter((s) => s.country === c.code)
            const clearsSelection = !isCurrent && value !== '' && value !== currentCode && isSelected

            return (
              <label
                key={c.code}
                className={cn(
                  'flex cursor-pointer items-center gap-3 py-1.5',
                  isCurrent
                    ? 'border-border border-b border-l-2 border-l-emerald-500 pr-3 pl-[10px]'
                    : isSelected
                      ? 'outline-primary rounded-md border-b border-transparent px-3 outline-1 -outline-offset-1'
                      : 'border-border border-b px-3 last:border-b-0',
                  stuckHere.length > 0 && 'flex-wrap gap-x-3 gap-y-1'
                )}
                // preventDefault — чтобы label не передал клик в радио (иначе выбор «вернулся» бы после сброса).
                // Текущая страна: клик глушится всегда — радиобаттон остаётся видимым, но не выбирается.
                onClick={
                  isCurrent
                    ? (event) => {
                        event.preventDefault()
                        if (value !== currentCode) onChange(currentCode)
                      }
                    : clearsSelection
                      ? (event) => {
                          event.preventDefault()
                          onChange('')
                        }
                      : undefined
                }
                title={isCurrent ? 'Это текущая нода' : clearsSelection ? 'Кликни, чтобы отменить выбор' : undefined}
              >
                <RadioGroupItem value={c.code} disabled={disabled} />

                <span className={cn('leading-none', isSelected || isCurrent ? 'text-lg' : 'text-lg')}>{flag || '🌐'}</span>

                <span className={cn('min-w-0 flex-1 truncate text-sm', isCurrent && 'font-semibold')}>{c.name}</span>

                {/* Звезда — всегда справа после имени, до host и бейджей. Клик не выбирает/не отменяет страну. */}
                <button
                  type="button"
                  className={cn(
                    'shrink-0 cursor-pointer',
                    favorites.includes(c.code) ? 'text-amber-400 hover:text-amber-300' : 'text-muted-foreground hover:text-amber-300'
                  )}
                  aria-label={favorites.includes(c.code) ? `Убрать из избранного: ${c.name}` : `В избранное: ${c.name}`}
                  aria-pressed={favorites.includes(c.code)}
                  onClick={(event) => {
                    event.preventDefault()
                    event.stopPropagation()
                    toggleFavorite(c.code)
                  }}
                >
                  {favorites.includes(c.code) ? <IconStarFilled className="size-4" /> : <IconStar className="size-4" />}
                </button>

                <span className="text-muted-foreground hidden max-w-44 truncate font-mono text-[11px] xl:block">{c.host}</span>

                {isCurrent && (
                  <Badge className="border-emerald-500/30 bg-emerald-500/15 px-2 text-[10px] font-medium text-emerald-300">текущая</Badge>
                )}

                {stuckHere.map((s) => (
                  <span key={s.slot} className="flex items-center gap-1.5">
                    <Badge
                      className="border-amber-500/30 bg-amber-500/15 px-2 text-[10px] font-medium text-amber-300"
                      title={`DELETE в кабинете не прошёл: слот ${s.slot} занимает лимит. Нода этой страны уже убрана.`}
                    >
                      слот висит в кабинете
                    </Badge>
                    <Button
                      size="xs"
                      variant="outline"
                      className="h-6 gap-1 border-amber-500/40 text-[11px] text-amber-200 hover:bg-amber-500/10"
                      disabled={freeDisabled}
                      onClick={(event) => {
                        event.preventDefault()
                        event.stopPropagation()
                        onFreeSlot?.(s.slot)
                      }}
                    >
                      <IconRefresh className="size-3" />
                      освободить
                    </Button>
                  </span>
                ))}
              </label>
            )
          })}
        </RadioGroup>

        {filtered.length === 0 && <p className="text-muted-foreground px-3 py-6 text-center text-xs">Ничего не найдено</p>}
      </div>
    </>
  )
}

/** Чипы порта (AWG3: 12968 default / 13000). Метка «default» по list.default_port (п.17),
 *  клик по выбранному снимает выбор — бар «Применить порт» живёт только при portDirty (п.2). */
function PortChips({
  ports,
  defaultPort,
  value,
  onPick,
  disabled,
}: {
  ports: number[]
  defaultPort: number
  value: number
  onPick: (p: number | null) => void
  disabled: boolean
}) {
  return (
    <>
      {ports.map((p) => (
        <button
          key={p}
          type="button"
          aria-pressed={p === value}
          disabled={disabled}
          onClick={() => onPick(p === value ? null : p)}
          className={cn(
            'rounded-md border px-2 py-0.5 font-mono text-[11px] disabled:opacity-50',
            p === value
              ? 'border-primary bg-primary/20 text-foreground font-medium'
              : 'border-input text-muted-foreground hover:bg-muted/30'
          )}
        >
          {p}
          {p === defaultPort ? ' default' : ''}
        </button>
      ))}
    </>
  )
}

/** Сегменты занятых слотов: «Занято N из M» (единственный счётчик слотов в панели). */
function SlotSegments({ used, max }: { used: number; max: number }) {
  return (
    <div className="flex items-center gap-2">
      <span className="text-muted-foreground text-xs">
        Занято <span className="text-foreground font-semibold">{used}</span> из {max} слотов
      </span>
      <span className="flex items-center gap-1">
        {Array.from({ length: max }, (_, i) => (
          <span key={i} className={cn('h-1.5 w-4 rounded-full', i < used ? 'bg-primary' : 'bg-muted')} />
        ))}
      </span>
    </div>
  )
}

export function RedShieldPanel({
  configs,
  isRunning,
  onReplaceConfigText,
  onConfigSaved,
  onPersistConfig,
  onRemoveConfigFile,
  showToast,
}: Props) {
  const [creds, setCreds] = useState<StoredCreds | null>(() => loadCreds())
  const [auth, setAuth] = useState<RsAuth | null>(null)
  const [domainInput, setDomainInput] = useState(creds?.domain ?? '')
  const [emailInput, setEmailInput] = useState(creds?.email ?? '')
  // П.14: пароль НЕ предзаполняем — пустое поле в режиме «Изменить» = без смены.
  const [passwordInput, setPasswordInput] = useState('')
  const [editCreds, setEditCreds] = useState(!creds)
  const [showDomainField, setShowDomainField] = useState(!!creds?.domain)

  const [list, setList] = useState<RsListResult | null>(null)
  const [listFetchedAt, setListFetchedAt] = useState<number | null>(null)
  const [loading, setLoading] = useState(false)
  const [busy, setBusy] = useState<null | 'login' | 'refresh' | 'switch' | 'remove' | 'import' | 'free' | 'write'>(null)
  const [selectedCode, setSelectedCode] = useState('') // импорт (без маркера)
  const [switchCode, setSwitchCode] = useState('') // переключение (с маркером)
  // П.2: порт-ловушка F5 — portChoice ставится ТОЛЬКО кликом по чипу; активный порт
  // инициализируется фактическим портом ноды из маркера, а не дефолтом списка.
  const [portChoice, setPortChoice] = useState<number | null>(null)
  const [filePath, setFilePath] = useState(DEFAULT_NODE_FILE)
  const [pendingWrite, setPendingWrite] = useState<{ fileName: string; built: BuiltBlocks; slotId?: string; country?: string } | null>(null)
  const overwriteRef = useRef(false)
  const [confirmRemove, setConfirmRemove] = useState(false)

  const [degraded, setDegraded] = useState<string | null>(null)
  const [showManualDomain, setShowManualDomain] = useState(false)
  const [manualDomain, setManualDomain] = useState('')

  const [stuckSlots, setStuckSlots] = useState<StuckSlot[]>([])
  const [writeFail, setWriteFail] = useState<WriteFail | null>(null)
  const [lastWriteTs, setLastWriteTs] = useState<number | null>(null)

  const [pendingYaml, setPendingYaml] = useState(false)
  const [editorOpen, setEditorOpen] = useState(false)
  const [disclaimerOpen, setDisclaimerOpen] = useState(false)

  // Настройки выпуска конфига (кабинет: «альтернативные хосты» + фильтрация DNS).
  // По умолчанию — как в кабинете: первый тумблер включён (флаг 1), фильтры выкл.
  const [hostPrefs, setHostPrefs] = useState<RsHostPrefs>(() =>
    lsRead<RsHostPrefs>(LS_HOST_PREFS, { alt: true, additional: false, ad: false, tracker: false, malware: false })
  )
  const updateHostPrefs = useCallback((patch: Partial<RsHostPrefs>) => {
    setHostPrefs((prev) => {
      const next = { ...prev, ...patch }
      lsWrite(LS_HOST_PREFS, next)

      return next
    })
  }, [])
  // Какие настройки применялись к текущему слоту (для плашки «настройки изменены»).
  const [appliedPrefs, setAppliedPrefs] = useState<{ slot: string; prefs: RsHostPrefs } | null>(() =>
    lsRead<{ slot: string; prefs: RsHostPrefs } | null>(LS_APPLIED_PREFS, null)
  )
  const recordAppliedPrefs = useCallback(
    (slot: string) => {
      const next = { slot, prefs: hostPrefs }
      lsWrite(LS_APPLIED_PREFS, next)
      setAppliedPrefs(next)
    },
    [hostPrefs]
  )
  const [fileDirty, setFileDirty] = useState(false)
  const [fileSaving, setFileSaving] = useState(false)
  const fileEditorRef = useRef<CodeMirrorRef>(null)
  const fileDirtyRef = useRef(false)
  fileDirtyRef.current = fileDirty

  // П.11: живой кулдаун API — отсчёт прямо на кнопках, интервал чистится на unmount.
  const [cooldownSec, setCooldownSec] = useState(() => Math.ceil(cooldownLeftMs() / 1000))
  useEffect(() => {
    const t = setInterval(() => setCooldownSec(Math.ceil(cooldownLeftMs() / 1000)), 400)

    return () => clearInterval(t)
  }, [])
  const tickCooldown = useCallback(() => setCooldownSec(Math.ceil(cooldownLeftMs() / 1000)), [])
  const cdActive = cooldownSec > 0
  const cdSuffix = cdActive ? ` (${cooldownSec} с)` : ''

  const configText = useMemo(() => {
    const idx = configs.findIndex((c) => c.file.endsWith('/config.yaml') || c.file === 'config.yaml')

    return idx >= 0 ? configs[idx].content : ''
  }, [configs])

  const marker = useMemo(() => parseMarkerInfo(configText), [configText])
  // Тумблеры отличаются от применённых к активному слоту — нужен перевыпуск
  // (чистая выкладка в redshieldPrefs.ts, покрыта node-тестами).
  const settingsDirty = settingsDirtyFor(marker?.slot, hostPrefs, appliedPrefs)
  const blocks = useMemo(() => (marker ? markerBlocks(configText) : []), [configText, marker])

  const providerPath = useMemo(() => {
    const providerBlock = blocks.find((b) => b.includes('type: file'))

    return providerBlock?.match(/path: ([^\n]+)/)?.[1]?.trim() ?? null
  }, [blocks])

  const providerFile = useMemo(() => (providerPath ? configs.find((c) => c.file === providerPath) : undefined), [configs, providerPath])
  const fileContent = providerFile?.content ?? ''

  useEffect(() => {
    if (providerPath && filePath === DEFAULT_NODE_FILE) setFilePath(providerPath)
  }, [providerPath, filePath])

  // Текущая страна отмечена радиобаттоном по умолчанию — после перезагрузки
  // выбор не «теряется» (switchCode === marker.country ⇒ CTA переключения скрыт).
  useEffect(() => {
    if (marker?.country) setSwitchCode(marker.country)
  }, [marker?.country])

  const ports = list?.ports ?? []
  // П.2/п.7: активный порт = фактический порт ноды (маркер) либо дефолт списка — не «первый чип».
  const nodePort = marker?.port ?? list?.default_port ?? ports[0] ?? 0
  const activePort = portChoice ?? nodePort
  // Выбор порта, равного текущему (маркер), — не «не применено».
  const portDirty = portChoice !== null && portChoice !== marker?.port

  const activeMeta = list?.countries.find((c) => c.code === marker?.country) ?? null
  const activeFlag = rsFlag(activeMeta) || countryFlag(marker?.country ?? '')
  const accountEmail = creds?.email ?? marker?.email ?? null
  // П.18: активная страна исчезла из свежего списка — бейдж + заблокированное «Обновить ноду».
  const currentCountryMissing = !!(marker?.country && list && !list.countries.some((x) => x.code === marker.country))
  const slotsFull = !!list && list.max_keys > 0 && list.used_keys >= list.max_keys
  const managed = !!creds

  const rootRef = useRef<HTMLDivElement>(null)
  const countriesRef = useRef<HTMLElement>(null)
  const loginFormRef = useRef<HTMLElement>(null)

  /** «Войти снова»: форма уже смонтирована (editCreds) — фокус и скролл к ней,
   *  а не disabled-кнопка. */
  const focusLoginForm = useCallback(() => {
    setEditCreds(true)
    const el = loginFormRef.current
    if (el) {
      el.scrollIntoView({ behavior: 'smooth', block: 'start' })
      el.querySelector<HTMLInputElement>('input')?.focus({ preventScroll: true })
    } else {
      window.setTimeout(() => loginFormRef.current?.querySelector<HTMLInputElement>('input')?.focus(), 0)
    }
  }, [])

  // П.15: вкладка открывается сверху — дисклеймер и hero не должны «уезжать».
  useEffect(() => {
    rootRef.current?.scrollTo({ top: 0 })
  }, [])

  /** П.F/п.G: персистентные состояния по email аккаунта (без email — 'anonymous'). */
  useEffect(() => {
    const key = accountEmail || 'anonymous'
    setStuckSlots(lsRead<Record<string, StuckSlot[]>>(LS_STUCK, {})[key] ?? [])
    setWriteFail(lsRead<Record<string, WriteFail>>(LS_WRITE_FAIL, {})[key] ?? null)
  }, [accountEmail])

  useEffect(() => {
    setLastWriteTs(accountEmail ? (lsRead<Record<string, number>>(LS_LAST_WRITE, {})[accountEmail] ?? null) : null)
  }, [accountEmail, marker?.slot])

  const emailForMarker = () => creds?.email ?? marker?.email ?? ''

  /** Ключ персистентности слотов/неудачных записей: email аккаунта, иначе 'anonymous'
   *  (слот не должен теряться, если emailForMarker() пуст при перевыпуске). */
  const persistKey = useCallback(() => accountEmail || emailForMarker() || 'anonymous', [accountEmail, creds, marker])

  const persistStuck = useCallback(
    (next: StuckSlot[]) => {
      setStuckSlots(next)
      const key = persistKey()
      const all = lsRead<Record<string, StuckSlot[]>>(LS_STUCK, {})
      if (next.length) all[key] = next
      else delete all[key]
      lsWrite(LS_STUCK, all)
    },
    [persistKey]
  )

  const addStuck = useCallback(
    (slot: string, country: string) => {
      persistStuck([...stuckSlots.filter((s) => s.slot !== slot), { slot, country }])
    },
    [persistStuck, stuckSlots]
  )

  const removeStuck = useCallback((slot: string) => persistStuck(stuckSlots.filter((s) => s.slot !== slot)), [persistStuck, stuckSlots])

  const persistFail = useCallback(
    (f: WriteFail | null) => {
      setWriteFail(f)
      const key = persistKey()
      const all = lsRead<Record<string, WriteFail>>(LS_WRITE_FAIL, {})
      if (f) all[key] = f
      else delete all[key]
      lsWrite(LS_WRITE_FAIL, all)
    },
    [persistKey]
  )

  /** Метка «конфиг перевыпущен <когда>» в hero. */
  const stampWrite = useCallback(() => {
    const t = Date.now()
    setLastWriteTs(t)
    if (!accountEmail) return
    const all = lsRead<Record<string, number>>(LS_LAST_WRITE, {})
    all[accountEmail] = t
    lsWrite(LS_LAST_WRITE, all)
  }, [accountEmail])

  // Зеркало list для applyUsedKeys: кэш списка на устройстве должен получать то же
  // used_keys, что и экран, иначе F5 покажет значение от последнего rsList (п.15).
  const listRef = useRef<RsListResult | null>(null)
  useEffect(() => {
    listRef.current = list
  }, [list])

  const applyUsedKeys = useCallback((email: string | null | undefined, used: number) => {
    const prev = listRef.current
    if (!prev) return
    const next = { ...prev, used_keys: used }
    listRef.current = next
    setList(next)
    if (email) void saveListCache(email, next)
  }, [])

  /** Сетевая деградация кабинета (домен мог смениться) — hero становится оранжевым. */
  const noteDegradation = useCallback((e: unknown) => {
    const msg = e instanceof Error ? e.message : String(e)
    if (DEGRADE_PREFIXES.some((p) => msg.startsWith(p))) setDegraded(msg)
  }, [])

  /** П.10: «будет доступно» (род действия). П.23: вызывается ПОСЛЕ ensureAuth. */
  const guardCooldown = useCallback(
    (action: string): boolean => {
      if (acquireFetchSlot()) {
        tickCooldown()

        return true
      }
      tickCooldown()
      showToast(
        `${action} будет доступно через ${Math.ceil(cooldownLeftMs() / 1000)} с. Мы обращаемся к API RedShield редко, чтобы не нагружать сервис.`,
        'warning'
      )

      return false
    },
    [showToast, tickCooldown]
  )

  /** Токен сессии: живой state или тихий логин по сохранённым кредам (1 POST).
   *  П.19: возвращает ИСПОЛЬЗОВАННЫЕ креды — никаких кастов потенциально stale state.
   *  Логин бронирует кулдаун ДО rsLogin (вызывающий, уже зарезервировавший слот
   *  под свой залп, передаёт { guardLogin: false } и не бронирует второй раз). */
  const ensureAuth = useCallback(
    async (opts?: { guardLogin?: boolean }): Promise<{ auth: RsAuth; creds: StoredCreds } | null> => {
      const c =
        creds ??
        (emailInput.trim() && passwordInput ? { domain: domainInput.trim(), email: emailInput.trim(), password: passwordInput } : null)
      if (!c) {
        showToast('Сначала войди в аккаунт RedShield.', 'error')

        return null
      }
      if (auth) return { auth, creds: c }
      if (opts?.guardLogin !== false && !guardCooldown('Вход в RedShield')) return null
      const r = await rsLogin(c)
      const a: RsAuth = { domain: r.domain, token: r.token }
      setAuth(a)
      if (!creds) setCreds(c)
      storeCreds(c)

      return { auth: a, creds: c }
    },
    [auth, creds, domainInput, emailInput, passwordInput, showToast, guardCooldown]
  )

  /** «Войти»: 1 POST (ALTCHA решает backend). Креды — только в localStorage браузера. */
  const login = useCallback(async () => {
    const email = emailInput.trim()
    // П.14: пустой пароль в режиме «Изменить» = без смены, используем сохранённый.
    const password = passwordInput || creds?.password || ''
    if (!email || !password) {
      showToast('Заполни email и пароль.', 'error')

      return
    }
    if (!guardCooldown('Вход в RedShield')) return
    setBusy('login')
    try {
      const c: StoredCreds = { domain: domainInput.trim(), email, password }
      const r = await rsLogin(c)
      setCreds(c)
      storeCreds(c)
      setAuth({ domain: r.domain, token: r.token })
      setEditCreds(false)
      setPasswordInput('')
      setDegraded(null)
      setPortChoice(null)
      setSelectedCode('')
      showToast(`Вошёл: ${email}`, 'success')
      try {
        const res = await rsList(c, { domain: r.domain, token: r.token })
        void saveListCache(email, res)
        setList(res)
        setListFetchedAt(Date.now())
      } catch (e) {
        noteDegradation(e)
        // Список прошлого аккаунта не оставляем: он не принадлежит новому входу.
        setList(null)
        setListFetchedAt(null)
      }
    } catch (e) {
      noteDegradation(e)
      showToast(e instanceof Error ? e.message : 'Не удалось войти в RedShield', 'error')
    } finally {
      setBusy(null)
    }
  }, [emailInput, passwordInput, creds, domainInput, showToast, noteDegradation, guardCooldown])

  /** П.20: «↺ Вернуть сохранённые креды» реально возвращает инпуты. */
  const restoreCreds = useCallback(() => {
    if (!creds) return
    setEmailInput(creds.email)
    setDomainInput(creds.domain)
    setPasswordInput('')
    setShowDomainField(!!creds.domain)
  }, [creds])

  /** «Выйти»: забыть креды/токен в этом браузере. Импорт в mihomo НЕ трогается —
   *  нода и занятый слот остаются работать, hero уходит в «управление приостановлено» (п.9). */
  const logout = useCallback(() => {
    wipeCreds()
    setCreds(null)
    setAuth(null)
    setEditCreds(true)
    setPasswordInput('')
    // Состояние прошлого аккаунта не показываем: список, деградация, выбор
    // страны и порт — сброс (localStorage-записи слотов/неудачных записей
    // остаются под своим ключом и подгрузятся при следующем входе).
    setList(null)
    setListFetchedAt(null)
    setDegraded(null)
    setSelectedCode('')
    setSwitchCode('')
    setPortChoice(null)
    setWriteFail(null)
    setStuckSlots([])
    showToast('Аккаунт забыт в этом браузере. Нода в mihomo продолжает работать; для управления войди снова.', 'success')
  }, [showToast])

  /** Список стран + слоты: 1 GET. Кулдаун бронируется ДО ensureAuth (иначе
   *  логин съедал бронь, а rsList после него блокировался). П.10: тост успеха. */
  const loadList = useCallback(
    async (silent = false) => {
      setLoading(true)
      try {
        if (!silent && !guardCooldown('Обновление списка')) return
        const sess = await ensureAuth({ guardLogin: silent })
        if (!sess) return
        const res = await rsList(sess.creds, sess.auth)
        void saveListCache(sess.creds.email, res)
        setList(res)
        setListFetchedAt(Date.now())
        setDegraded(null)
        if (!silent) showToast('Список обновлён', 'success')
      } catch (e) {
        noteDegradation(e)
        if (!silent) showToast(e instanceof Error ? e.message : 'Не удалось получить список стран', 'error')
      } finally {
        setLoading(false)
      }
    },
    [ensureAuth, guardCooldown, showToast, noteDegradation]
  )

  // Автозагрузка списка (п.3 QA): при живом маркере ИЛИ живых кредах — сначала кэш на
  // устройстве (F5-безопасно, 0 запросов), при пустом кэше — один тихий запрос.
  // Лечит тупик «пустая панель» после «Убрать» + F5 (маркер уже null, креды живы).
  const autoKeyRef = useRef<string | null>(null)
  const loadListRef = useRef(loadList)
  useEffect(() => {
    loadListRef.current = loadList
  }, [loadList])

  useEffect(() => {
    const key = creds?.email ?? marker?.email ?? null
    if (!key || autoKeyRef.current === key) return
    autoKeyRef.current = key

    let cancelled = false

    void (async () => {
      const cached = await fetchListCache(key)
      if (cancelled) return
      if (cached) {
        setList(cached.list)
        setListFetchedAt(cached.fetchedAt)

        return
      }
      if (!creds || cooldownLeftMs() > 0) return
      await loadListRef.current(true)
    })()

    return () => {
      cancelled = true
    }
  }, [creds, marker])

  /** «Найти живой домен» — повторить с пустым доменом: авто-разведка на backend. */
  const probeDomain = useCallback(async () => {
    if (!creds) {
      setEditCreds(true)
      showToast('Сначала введи креды — поиск домена идёт под логином.', 'error')

      return
    }
    if (!guardCooldown('Поиск домена')) return
    setBusy('refresh')
    try {
      const r = await rsLogin({ ...creds, domain: '' })
      const a: RsAuth = { domain: r.domain, token: r.token }
      setAuth(a)
      const res = await rsList(creds, a)
      void saveListCache(creds.email, res)
      setList(res)
      setListFetchedAt(Date.now())
      setDegraded(null)
      showToast(`Домен найден: ${r.domain}`, 'success')
    } catch (e) {
      noteDegradation(e)
      showToast(e instanceof Error ? e.message : 'Живой домен не найден', 'error')
    } finally {
      setBusy(null)
    }
  }, [creds, guardCooldown, showToast, noteDegradation])

  /** «Проверить и войти» с ручным доменом из деградированного hero. */
  const manualDomainCheck = useCallback(async () => {
    const d = manualDomain.trim()
    if (!d) return
    const c: StoredCreds | null =
      creds ?? (emailInput.trim() && passwordInput ? { domain: d, email: emailInput.trim(), password: passwordInput } : null)
    if (!c) {
      setDomainInput(d)
      setShowDomainField(true)
      setEditCreds(true)
      showToast('Домен подставлен в форму входа — заполни email и пароль.', 'warning')

      return
    }
    if (!guardCooldown('Вход в RedShield')) return
    setBusy('login')
    try {
      const next: StoredCreds = { ...c, domain: d }
      const r = await rsLogin(next)
      setCreds(next)
      storeCreds(next)
      setAuth({ domain: r.domain, token: r.token })
      setDomainInput(d)
      setShowDomainField(true)
      setDegraded(null)
      setShowManualDomain(false)
      setManualDomain('')
      showToast(`Вошёл через ${r.domain}`, 'success')
      try {
        const res = await rsList(next, { domain: r.domain, token: r.token })
        void saveListCache(next.email, res)
        setList(res)
        setListFetchedAt(Date.now())
      } catch (e) {
        noteDegradation(e)
        setList(null)
        setListFetchedAt(null)
      }
    } catch (e) {
      noteDegradation(e)
      showToast(e instanceof Error ? e.message : 'Не удалось войти по указанному домену', 'error')
    } finally {
      setBusy(null)
    }
  }, [manualDomain, creds, emailInput, passwordInput, showToast, noteDegradation, guardCooldown])

  /** Вставка/замена блоков в config.yaml одной текстовой операцией (как в Amnezia Premium). */
  const applyBlocksToConfig = useCallback(
    (blk: { provider?: string; group?: string; providerName?: string }): boolean => {
      const current = findConfigText()
      let updated = current

      if (current.includes(MARKER_PREFIX)) {
        updated = replaceMarkerBlocks(updated, { provider: blk.provider })
        updated = updated.replace(MARKER_BLOCK_REGEX, (m) => (m.includes('type: selector') ? '' : m))
      } else if (blk.provider) {
        updated = insertTopLevelBlock(updated, 'proxy-providers', blk.provider, 'end')
      }

      if (blk.providerName) {
        updated =
          addProviderToUseList(updated, blk.providerName) ??
          (blk.group ? insertTopLevelBlock(updated, 'proxy-groups', blk.group, 'end') : updated)
      }

      if (updated !== current) onReplaceConfigText(updated)

      return true
    },
    [onReplaceConfigText]
  )

  /** Запись файла провайдера. Возврат: 'ok' — записан; 'pending' — диалог
   *  «файл уже существует» (слот держится в pendingWrite); 'error' — любая
   *  ошибка записи: вызывающий обязан зафиксировать слот через addStuck,
   *  иначе слот после rsConfig утечёт из лимита. */
  const writeProviderFile = useCallback(
    async (built: BuiltBlocks, existing: boolean, slotId?: string, country?: string): Promise<'ok' | 'pending' | 'error'> => {
      let res: Response
      try {
        res = await fetch('/api/configs', {
          method: existing ? 'PUT' : 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ file: built.filePath, content: built.fileContent }),
        })
      } catch (e) {
        showToast(e instanceof Error ? e.message : 'Не удалось сохранить файл', 'error')

        return 'error'
      }
      const data = (await res.json().catch(() => null)) as { error?: string } | null

      // Бэкенд всегда отвечает HTTP 200: статус — в success/error тела, не в status-коде.
      if (data?.error || !res.ok) {
        // П.6: слот уже создан — запоминаем id, чтобы отмена диалога «файл существует»
        // могла освободить его (иначе id теряется и слот течёт из лимита 10).
        if (!existing && data?.error === 'File already exists') {
          setPendingWrite({ fileName: built.filePath.split('/').pop() ?? '', built, slotId, country })

          return 'pending'
        }
        showToast(data?.error ?? `Не удалось сохранить файл (HTTP ${res.status})`, 'error')

        return 'error'
      }

      applyBlocksToConfig({ provider: built.provider, group: built.group, providerName: built.providerName })
      onConfigSaved(built.filePath, built.fileContent)
      // Ждём реальной записи config.yaml на устройстве: persistAmneziaConfig
      // всегда resolve() (ошибку он тостит сам), поэтому «перезагрузился»
      // заявляем только после await, а при throw — warning вместо успеха.
      try {
        await onPersistConfig?.()
      } catch {
        showToast('Файл сохранён, но config.yaml не записан на устройство — сохрани вручную.', 'warning')

        return 'ok'
      }
      stampWrite()
      persistFail(null)
      showToast(`Файл ${built.filePath.split('/').pop()} сохранён, провайдер добавлен в config.yaml, mihomo перезагрузился.`, 'success')

      return 'ok'
    },
    [applyBlocksToConfig, onConfigSaved, onPersistConfig, showToast, stampWrite, persistFail]
  )

  /** П.6: отмена диалога «файл уже существует» после созданного слота — авто-освобождение.
   *  id слота захватывается ДО сброса pendingWrite; при любом неуспехе
   *  (кулдаун, нет сессии, упал rsRemove) — addStuck + тост, слот не теряется. */
  const cancelPendingWrite = useCallback(async () => {
    const pw = pendingWrite
    setPendingWrite(null)
    if (!pw?.slotId) return
    const fail = () => {
      addStuck(pw.slotId!, pw.country ?? '')
      showToast('Импорт отменён, но слот в кабинете не освобождён — освободи вручную (иначе кончится лимит 10).', 'warning')
    }
    if (!guardCooldown('Освобождение слота')) {
      fail()

      return
    }
    let sess: Awaited<ReturnType<typeof ensureAuth>>
    try {
      sess = await ensureAuth({ guardLogin: false })
    } catch {
      sess = null
    }
    if (!sess) {
      fail()

      return
    }
    try {
      const r = await rsRemove(sess.creds, sess.auth, pw.slotId)
      applyUsedKeys(sess.creds.email, r.used_keys)
      showToast('Импорт отменён — созданный слот освобождён.', 'success')
    } catch {
      fail()
    }
  }, [pendingWrite, ensureAuth, guardCooldown, addStuck, applyUsedKeys, showToast])

  /** «Импортировать»: конфиг страны (create + dl/2) → файл провайдера → блоки.
   *  Слот остаётся занятым (освободится только «Убрать»). */
  const applyImport = useCallback(async () => {
    if (busy) return
    const country = list?.countries.find((c) => c.code === selectedCode)
    if (!list || !country) {
      showToast('Выбери страну', 'error')

      return
    }
    if (!filePath.trim()) {
      showToast('Укажите путь для файла с нодой', 'error')

      return
    }
    // П.17: без портов в списке CTA заблокирована, порт 0 в API не уходит.
    if (!ports.length || activePort <= 0) {
      showToast('Порты не получены — нажми «Страны и слоты»', 'error')

      return
    }

    setBusy('import')
    try {
      if (!guardCooldown('Запрос к RedShield')) return
      const sess = await ensureAuth({ guardLogin: false })
      if (!sess) return
      const res = await rsConfig(sess.creds, sess.auth, country.code, activePort, undefined, altHostsFlag(hostPrefs), hostPrefs)
      let built: BuiltBlocks
      try {
        built = buildBlocks({
          marker: { domain: res.auth.domain, email: emailForMarker(), country: country.code, slot: res.slot_id, port: res.port },
          country: { code: country.code, name: country.name, flag: country.flag },
          ini: res.ini,
          filePath: filePath.trim(),
        })
      } catch (e) {
        showToast(`Не удалось сконвертировать конфиг: ${e instanceof Error ? e.message : 'неизвестная ошибка'}`, 'error')
        // Созданный слот без конфига = утечка: пробуем освободить сразу.
        try {
          await rsRemove(sess.creds, res.auth, res.slot_id)
        } catch {
          addStuck(res.slot_id, country.code)
        }

        return
      }
      setAuth(res.auth)
      applyUsedKeys(sess.creds.email, res.used_keys)
      setPortChoice(null)
      // Ждём записи файла: любая ошибка после rsConfig — addStuck, а не тихий
      // тост (иначе слот теряется). 'pending' — диалог «файл существует»
      // сам решит (перезаписать / освободить в cancelPendingWrite).
      try {
        const result = await writeProviderFile(built, false, res.slot_id, country.code)
        if (result === 'ok') recordAppliedPrefs(res.slot_id)
        else if (result === 'error') addStuck(res.slot_id, country.code)
      } catch {
        addStuck(res.slot_id, country.code)
      }
    } catch (e) {
      noteDegradation(e)
      showToast(e instanceof Error ? e.message : 'Не удалось получить конфиг RedShield', 'error')
    } finally {
      setBusy(null)
    }
  }, [
    busy,
    list,
    selectedCode,
    filePath,
    ports.length,
    activePort,
    ensureAuth,
    guardCooldown,
    writeProviderFile,
    applyUsedKeys,
    addStuck,
    showToast,
    noteDegradation,
  ])

  /** Перезапись файла ноды + BEGIN-строки (страна/slot/port) без касания тел блоков. */
  const applyCountry = useCallback(
    async (slotId: string, newCountry: string, newPort: number, ini: string): Promise<boolean> => {
      if (!marker || !providerPath) return false
      const domain = auth?.domain ?? marker.domain ?? ''
      // Слот уже выпущен (backend удалил старый): любая ошибка ниже — persistFail
      // с НОВЫМ slot_id независимо от email (ключ persistKey: email ?? 'anonymous'),
      // только метаданные — без fileContent с приватными ключами.
      const fail = (msg: string) => {
        showToast(msg, 'error')
        persistFail({
          email: emailForMarker() || 'anonymous',
          domain,
          fileName: providerPath.split('/').pop() ?? '',
          filePath: providerPath,
          slot: slotId,
          country: newCountry,
          port: newPort,
        })

        return false
      }
      let built: BuiltBlocks
      try {
        built = buildBlocks({
          marker: { domain, email: emailForMarker(), country: newCountry, slot: slotId, port: newPort },
          country: {
            code: newCountry,
            name: list?.countries.find((c) => c.code === newCountry)?.name ?? newCountry,
            flag: list?.countries.find((c) => c.code === newCountry)?.flag,
          },
          ini,
          filePath: providerPath,
        })
      } catch (e) {
        return fail(`Не удалось сконвертировать конфиг: ${e instanceof Error ? e.message : 'неизвестная ошибка'}`)
      }

      let data: { error?: string } | null
      let res: Response
      try {
        res = await fetch('/api/configs', {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ file: built.filePath, content: built.fileContent }),
        })
        data = (await res.json().catch(() => null)) as { error?: string } | null
      } catch (e) {
        return fail(e instanceof Error ? e.message : 'Не удалось сохранить файл')
      }
      if (data?.error || !res.ok) {
        return fail(data?.error ?? `Не удалось сохранить файл (HTTP ${res.status})`)
      }

      onConfigSaved(built.filePath, built.fileContent)
      // Тело провайдера не меняется — только BEGIN-строка (slot/port могли смениться).
      const fresh = findConfigText()
      onReplaceConfigText(
        updateMarkerLine(fresh, {
          domain,
          email: emailForMarker(),
          country: newCountry,
          slot: slotId,
          port: newPort,
        })
      )
      try {
        await onPersistConfig?.()
      } catch {
        showToast('Файл сохранён, но config.yaml не записан на устройство — сохрани вручную.', 'warning')

        return false
      }
      stampWrite()
      persistFail(null)
      recordAppliedPrefs(slotId)

      return true
    },
    [
      marker,
      providerPath,
      auth,
      list,
      onReplaceConfigText,
      onConfigSaved,
      onPersistConfig,
      showToast,
      persistFail,
      stampWrite,
      recordAppliedPrefs,
    ]
  )

  /** «Обновить ноду» / «Применить порт N»: перевыпуск слота активной страны (новый
   *  конфиг, старый слот удаляется после успеха). 2 POST + 1 DELETE. */
  const reissue = useCallback(async () => {
    if (!marker?.country || busy || !list || currentCountryMissing) return
    if (!ports.length || activePort <= 0) {
      showToast('Порты не получены — нажми «Страны и слоты»', 'error')

      return
    }
    setBusy('refresh')
    try {
      if (!guardCooldown('Запрос к RedShield')) return
      const sess = await ensureAuth({ guardLogin: false })
      if (!sess) return
      const res = await rsConfig(
        sess.creds,
        sess.auth,
        marker.country,
        activePort,
        marker.slot ?? undefined,
        altHostsFlag(hostPrefs),
        hostPrefs
      )
      const ok = await applyCountry(res.slot_id, marker.country, res.port, res.ini)
      if (ok) {
        setAuth(res.auth)
        applyUsedKeys(sess.creds.email, res.used_keys)
        setPortChoice(null)
        showToast(`Конфиг «${activeMeta?.name ?? marker.country}» перевыпущен (порт ${res.port}), mihomo перезагрузился.`, 'success')
      }
    } catch (e) {
      noteDegradation(e)
      showToast(e instanceof Error ? e.message : 'Не удалось обновить конфиг', 'error')
    } finally {
      setBusy(null)
    }
  }, [
    marker,
    busy,
    list,
    currentCountryMissing,
    ports.length,
    activePort,
    ensureAuth,
    guardCooldown,
    applyCountry,
    applyUsedKeys,
    activeMeta,
    showToast,
    noteDegradation,
  ])

  /** «Переключить: <им.п.>»: новый слот новой страны, старый освобождается (replace_slot_id). */
  const switchCountry = useCallback(async () => {
    if (!marker || !switchCode || switchCode === marker.country || busy || currentCountryMissing) return
    if (!ports.length || activePort <= 0) {
      showToast('Порты не получены — нажми «Страны и слоты»', 'error')

      return
    }
    setBusy('switch')
    try {
      if (!guardCooldown('Запрос к RedShield')) return
      const sess = await ensureAuth({ guardLogin: false })
      if (!sess) return
      const res = await rsConfig(
        sess.creds,
        sess.auth,
        switchCode,
        activePort,
        marker.slot ?? undefined,
        altHostsFlag(hostPrefs),
        hostPrefs
      )
      const ok = await applyCountry(res.slot_id, switchCode, res.port, res.ini)
      if (ok) {
        setAuth(res.auth)
        applyUsedKeys(sess.creds.email, res.used_keys)
        const meta = list?.countries.find((x) => x.code === switchCode)
        setPortChoice(null)
        // Грамматика зафиксирована: имя страны в им.п. после двоеточия, без падежей (п.12).
        showToast(`Переключено: ${rsFlag(meta) || '🌐'} ${meta?.name || switchCode}. mihomo перезагрузился.`, 'success')
      }
    } catch (e) {
      noteDegradation(e)
      showToast(e instanceof Error ? e.message : 'Не удалось переключить страну', 'error')
    } finally {
      setBusy(null)
    }
  }, [
    marker,
    switchCode,
    busy,
    currentCountryMissing,
    ports.length,
    activePort,
    ensureAuth,
    guardCooldown,
    applyCountry,
    applyUsedKeys,
    list,
    showToast,
    noteDegradation,
  ])

  /** «Убрать»: DELETE слота + провайдер/нода/marker из конфигов. Порядок:
   *  сначала config.yaml (mihomo перечитывается без провайдера), потом файл, потом слот. */
  const removeCountry = useCallback(async () => {
    if (!marker || busy) return
    setBusy('remove')
    try {
      const oldPath = providerPath
      const oldName = oldPath ? providerNameFromPath(oldPath) : undefined
      const current = findConfigText()
      onReplaceConfigText(stripMarkerBlocks(current, oldName))
      await onPersistConfig?.()
      if (oldPath) {
        const res = await fetch('/api/configs', {
          method: 'DELETE',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ file: oldPath }),
        }).catch(() => null)
        const delData = (await res?.json().catch(() => null)) as { error?: string } | null
        if (res && !delData?.error) onRemoveConfigFile?.(oldPath)
        else showToast('Файл с нодой не удалён — убери его вручную во вкладке «Конфигурация».', 'warning')
      }
      if (marker.slot) {
        let freed = false
        if (creds) {
          try {
            if (!guardCooldown('Освобождение слота')) throw new Error('cooldown')
            const sess = await ensureAuth({ guardLogin: false })
            if (!sess) throw new Error('no creds')
            const r = await rsRemove(sess.creds, sess.auth, marker.slot)
            applyUsedKeys(sess.creds.email, r.used_keys)
            freed = true
          } catch {
            freed = false
          }
        }
        if (freed) removeStuck(marker.slot)
        else {
          // П.F: «слот висит» — персистентно, бейдж на строке страны, до успеха освобождения.
          addStuck(marker.slot, marker.country ?? '')
          showToast(
            creds
              ? `Слот в кабинете RedShield не освобождён — освободи кнопкой «освободить» или вручную (иначе кончится лимит ${list?.max_keys ?? 10}).`
              : 'Слот в кабинете RedShield не освобождён (нет кредов) — войди и нажми «освободить» на строке страны.',
            'warning'
          )
        }
      }
      setSwitchCode('')
      setSelectedCode('')
      setPortChoice(null)
      showToast('Страна убрана из профиля.', 'success')
    } finally {
      setBusy(null)
    }
  }, [
    marker,
    busy,
    providerPath,
    creds,
    list,
    onReplaceConfigText,
    onPersistConfig,
    onRemoveConfigFile,
    ensureAuth,
    guardCooldown,
    applyUsedKeys,
    addStuck,
    removeStuck,
    showToast,
  ])

  /** П.F: повтор DELETE незакрытого слота прямо из списка стран. */
  const resolveStuckSlot = useCallback(
    async (slotId: string) => {
      setBusy('free')
      try {
        if (!guardCooldown('Освобождение слота')) return
        const sess = await ensureAuth({ guardLogin: false })
        if (!sess) return
        const r = await rsRemove(sess.creds, sess.auth, slotId)
        applyUsedKeys(sess.creds.email, r.used_keys)
        removeStuck(slotId)
        showToast('Слот освобождён в кабинете.', 'success')
      } catch (e) {
        showToast(e instanceof Error ? e.message : 'Слот не освобождён — попробуй позже', 'error')
      } finally {
        setBusy(null)
      }
    },
    [ensureAuth, guardCooldown, applyUsedKeys, removeStuck, showToast]
  )

  /** П.7 review/G: повтор ПЕРЕВЫПУСКАЕТ конфиг через rsConfig (свежий слот,
   *  старый неудачный слот уходит через replaceSlotId) — сохранённого
   *  fileContent в localStorage нет (там приватные ключи). Если маркер уже
   *  на этом слоте/стране — запись актуальна: чистим и не пересоздаём. */
  const retryWrite = useCallback(async () => {
    if (!writeFail || busy) return
    if (!marker || (marker.slot === writeFail.slot && marker.country === writeFail.country)) {
      persistFail(null)
      showToast('Запись уже актуальна — повтор не нужен.', 'warning')

      return
    }
    setBusy('write')
    try {
      if (!guardCooldown('Перевыпуск конфига')) return
      const sess = await ensureAuth({ guardLogin: false })
      if (!sess) return
      const res = await rsConfig(
        sess.creds,
        sess.auth,
        writeFail.country,
        writeFail.port,
        writeFail.slot,
        altHostsFlag(hostPrefs),
        hostPrefs
      )
      const failWith = (slot: string, port: number) =>
        persistFail({
          email: emailForMarker() || 'anonymous',
          domain: res.auth.domain,
          fileName: writeFail.fileName,
          filePath: writeFail.filePath,
          slot,
          country: writeFail.country,
          port,
        })
      let built: BuiltBlocks
      try {
        built = buildBlocks({
          marker: { domain: res.auth.domain, email: emailForMarker(), country: writeFail.country, slot: res.slot_id, port: res.port },
          country: {
            code: writeFail.country,
            name: list?.countries.find((c) => c.code === writeFail.country)?.name ?? writeFail.country,
            flag: list?.countries.find((c) => c.code === writeFail.country)?.flag,
          },
          ini: res.ini,
          filePath: writeFail.filePath,
        })
      } catch (e) {
        showToast(`Не удалось сконвертировать конфиг: ${e instanceof Error ? e.message : 'неизвестная ошибка'}`, 'error')
        try {
          await rsRemove(sess.creds, res.auth, res.slot_id)
        } catch {
          addStuck(res.slot_id, writeFail.country)
        }
        failWith(res.slot_id, res.port)

        return
      }
      const result = await writeProviderFile(built, true, res.slot_id, writeFail.country)
      if (result === 'error') {
        failWith(res.slot_id, res.port)

        return
      }
      setAuth(res.auth)
      applyUsedKeys(sess.creds.email, res.used_keys)
    } catch (e) {
      noteDegradation(e)
      showToast(e instanceof Error ? e.message : 'Не удалось повторить запись', 'error')
    } finally {
      setBusy(null)
    }
  }, [
    writeFail,
    busy,
    marker,
    list,
    ensureAuth,
    guardCooldown,
    writeProviderFile,
    applyUsedKeys,
    addStuck,
    persistFail,
    noteDegradation,
    showToast,
  ])

  // ---------- Файл конфигурации: редактор ----------

  const loadFileIntoEditor = useCallback(() => {
    if (!fileEditorRef.current || !fileContent) return
    fileEditorRef.current.setSavedContent(fileContent)
    fileEditorRef.current.setValue(fileContent, fileContent)
    fileEditorRef.current.setLanguage('yaml')
    if (providerPath) fileEditorRef.current.validate(providerPath)
    setFileDirty(false)
  }, [fileContent, providerPath])

  useEffect(() => {
    if (!providerPath || !fileContent || fileDirtyRef.current) return
    if (fileEditorRef.current) {
      fileEditorRef.current.setSavedContent(fileContent)
      fileEditorRef.current.setValue(fileContent, fileContent)
      fileEditorRef.current.setLanguage('yaml')
    }
    setFileDirty(false)
  }, [fileContent, providerPath])

  const doSaveFile = useCallback(
    async (content: string) => {
      if (!providerPath) return
      setFileSaving(true)
      try {
        // П.5: ?validate=mihomo — боевой бэк валидирует и перезагружает живой mihomo.
        const res = await fetch('/api/configs?validate=mihomo', {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ file: providerPath, content }),
        })
        const data = (await res.json().catch(() => null)) as { error?: string } | null
        if (data?.error || !res.ok) {
          showToast(data?.error ?? `Не удалось сохранить файл (HTTP ${res.status})`, 'error')

          return
        }
        fileEditorRef.current?.setSavedContent(content)
        setFileDirty(false)
        onConfigSaved(providerPath, content)
        showToast('Файл сохранён. Примените конфигурацию, чтобы изменения вступили в силу.', 'success')
      } catch (e) {
        showToast(e instanceof Error ? e.message : 'Не удалось сохранить файл', 'error')
      } finally {
        setFileSaving(false)
      }
    },
    [providerPath, onConfigSaved, showToast]
  )

  /** П.5: фронтовая синтаксическая проверка YAML перед PUT — защита «не сломать VPN по невнимательности». */
  const saveFile = useCallback(() => {
    if (!providerPath || !fileEditorRef.current) return
    const content = fileEditorRef.current.getValue()
    let invalid = false
    try {
      invalid = parseDocument(content).errors.length > 0
    } catch {
      invalid = true
    }
    if (invalid) {
      setPendingYaml(true)

      return
    }
    void doSaveFile(content)
  }, [providerPath, doSaveFile])

  const selectedMeta = list?.countries.find((c) => c.code === selectedCode) ?? null
  const switchMeta = list?.countries.find((c) => c.code === switchCode) ?? null
  const heroDomain = auth?.domain || list?.domain || marker?.domain || ''
  const triedDomains = useMemo(() => {
    const seen = new Set<string>()
    for (const d of [auth?.domain, creds?.domain, list?.domain, marker?.domain]) if (d) seen.add(d)

    return [...seen]
  }, [auth, creds, list, marker])

  // Base UI AlertDialog не закрывается по клику по фону (pointer-dismissal
  // у него отключён в принципе), а onOpenChange без guard'а этого не лечит.
  // Клик по фону — отдельный listener: таргет вне попапа → закрыть.
  useEffect(() => {
    if (!confirmRemove) return
    const onPointerDown = (event: PointerEvent) => {
      if (!(event.target as HTMLElement).closest('[data-slot="alert-dialog-content"]')) setConfirmRemove(false)
    }
    window.addEventListener('pointerdown', onPointerDown)

    return () => window.removeEventListener('pointerdown', onPointerDown)
  }, [confirmRemove])

  const focusCountries = useCallback(() => {
    countriesRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' })
    countriesRef.current?.querySelector<HTMLInputElement>('input[placeholder^="Поиск"]')?.focus()
  }, [])

  /** Сегменты hero-подстроки «домен … ✓ · подписка до … · конфиг перевыпущен …». */
  const heroSubline = (
    <>
      {heroDomain && (
        <>
          домен <span className="text-foreground font-mono">{heroDomain}</span> <span className="text-emerald-400">✓</span>
        </>
      )}
      {list?.paid_till && <> · подписка до {fmtDate(list.paid_till)}</>}
      {lastWriteTs != null && <> · конфиг перевыпущен {fmtWhen(lastWriteTs)}</>}
    </>
  )

  /** Аккаунт — схлопнут в подстроку hero (вместо секции «Аккаунт»). */
  // Тумблеры выпуска конфига (кабинет: alt_hosts_flag + фильтрация DNS).
  // Применяются к следующему импорту/переключению/«Обновить ноду».
  const hostToggles = (
    <div className="border-border mt-3 border-t pt-2.5">
      <div className="flex flex-wrap items-center gap-x-8 gap-y-2">
        <span className="flex shrink-0 items-center gap-2 whitespace-nowrap">
          <Switch
            checked={hostPrefs.alt}
            onCheckedChange={(v) => updateHostPrefs({ alt: v, ...(v ? {} : { additional: false }) })}
            aria-label="Альтернативные хосты"
          />
          <span className="text-xs">Альтернативные хосты</span>
          <span className="text-muted-foreground text-[11px]">маскирующийся поддомен</span>
          <TooltipProvider>
            <Tooltip>
              <TooltipTrigger
                render={
                  <span
                    className="text-muted-foreground inline-flex size-4 cursor-default items-center justify-center rounded-full border text-[10px]"
                    aria-label="Что это"
                  >
                    ?
                  </span>
                }
              />
              <TooltipContent className="max-w-56">
                Эндпоинт с маскирующимся поддоменом (например, pt.429ouhr…xyz). Обычный хост *.superbhost.xyz часто недоступен.
              </TooltipContent>
            </Tooltip>
          </TooltipProvider>
        </span>
        <span className="flex shrink-0 items-center gap-2 whitespace-nowrap">
          <Switch
            checked={hostPrefs.alt && hostPrefs.additional}
            disabled={!hostPrefs.alt}
            onCheckedChange={(v) => updateHostPrefs({ additional: v })}
            aria-label="Дополнительные альтернативные хосты"
          />
          <span className="text-xs">Дополнительные</span>
          <span className="text-muted-foreground text-[11px]">ещё один уровень маскировки</span>
          <TooltipProvider>
            <Tooltip>
              <TooltipTrigger
                render={
                  <span
                    className="text-muted-foreground inline-flex size-4 cursor-default items-center justify-center rounded-full border text-[10px]"
                    aria-label="Что это"
                  >
                    ?
                  </span>
                }
              />
              <TooltipContent className="max-w-56">
                Другой уровень маскировки: эндпоинт на отдельном фронтинг-домене (pt.h98r32…xyz). Включается только вместе с первым.
              </TooltipContent>
            </Tooltip>
          </TooltipProvider>
        </span>
        <span className="text-muted-foreground ml-auto text-[11px]">применяются к следующему конфигу</span>
      </div>
      <div className="mt-2 flex flex-wrap items-center gap-x-6 gap-y-2">
        <span className="text-muted-foreground text-[11px] font-semibold tracking-wider uppercase">Фильтрация DNS</span>
        {([['ad', 'Реклама'] as const, ['tracker', 'Трекеры'] as const, ['malware', 'Malware'] as const] as const).map(([key, label]) => (
          <span key={key} className="flex shrink-0 items-center gap-2 whitespace-nowrap">
            <Switch checked={hostPrefs[key]} onCheckedChange={(v) => updateHostPrefs({ [key]: v })} aria-label={label} />
            <span className="text-xs">{label}</span>
          </span>
        ))}
        <span className="text-muted-foreground text-[11px]">блокировка рекламных, трекерных и вредоносных доменов в DNS</span>
      </div>
    </div>
  )

  const heroAccountRow = creds && (
    <div className="text-muted-foreground border-border mt-4 flex flex-wrap items-center gap-x-2 gap-y-1 border-t pt-2.5 text-[11px]">
      <span>{creds.email}</span>
      <span>·</span>
      <Button size="xs" variant="ghost" className="h-6 gap-1 px-1.5 text-[11px]" onClick={() => setEditCreds(true)}>
        Изменить
      </Button>
      <Button
        size="xs"
        variant="ghost"
        className="h-6 gap-1 px-1.5 text-[11px]"
        disabled={busy !== null}
        onClick={logout}
        title="Забыть креды в этом браузере (нода в mihomo продолжит работать)"
      >
        <IconLogout className="size-3" />
        Забыть браузер
      </Button>
      <span className="ml-auto hidden xl:inline">
        домен определён автоматически · токен жив до «Забыть браузер» · нода переживает выход
      </span>
    </div>
  )

  const hero = degraded ? (
    /* Состояние 1: сетевая деградация — домен мог смениться, нода жива. */
    <section className="rounded-xl border border-amber-500/30 bg-amber-500/[0.06] p-4">
      <div className="flex flex-wrap items-center gap-2">
        <IconAlertTriangle className="size-4 text-amber-400" />
        <span className="text-xs font-semibold tracking-wider text-amber-300 uppercase">Кабинет недоступен</span>
        <span className="text-foreground text-sm">— домен мог смениться</span>
      </div>
      <p className="text-muted-foreground mt-1.5 text-xs">
        {marker ? (
          <>
            {activeFlag || '🌐'} {activeMeta?.name || marker.country || 'Нода'} продолжает работать — VPN не тронут.{' '}
          </>
        ) : null}
        Пробовали: {triedDomains.length ? <span className="font-mono">{triedDomains.join(', ')}</span> : 'автопоиск домена'}
      </p>
      <div className="mt-3 flex flex-wrap items-center gap-2">
        <Button
          size="sm"
          variant="outline"
          className="h-8 gap-1.5 border-amber-500/40 text-xs text-amber-200 hover:bg-amber-500/10"
          disabled={busy !== null || cdActive}
          onClick={() => void probeDomain()}
          title="1 запрос: заново определить живой домен кабинета (rsvlink → кандидаты → /domains)"
        >
          {busy === 'refresh' ? <IconLoader className="size-3.5 animate-spin" /> : <IconSearch className="size-3.5" />}
          Найти живой домен{cdSuffix}
        </Button>
        <Button
          size="sm"
          variant="outline"
          className="text-foreground h-8 gap-1.5 text-xs"
          disabled={busy !== null}
          onClick={() => setShowManualDomain((v) => !v)}
        >
          <IconArrowRight className="size-3.5" />
          Ввести вручную
        </Button>
      </div>
      {showManualDomain && (
        <>
          <div className="mt-2.5 flex flex-wrap items-center gap-2">
            <Input
              value={manualDomain}
              onChange={(event) => setManualDomain(event.target.value)}
              onKeyDown={(event) => {
                if (event.key === 'Enter') void manualDomainCheck()
              }}
              placeholder="my2.myrsv.info"
              className="h-8 w-52 font-mono text-xs"
              spellCheck={false}
              aria-label="Домен кабинета вручную"
              autoComplete="off"
            />
            <Button
              size="sm"
              className="h-8 text-xs"
              disabled={!manualDomain.trim() || busy === 'login'}
              onClick={() => void manualDomainCheck()}
            >
              {busy === 'login' ? <IconLoader className="size-3.5 animate-spin" /> : null}
              Проверить и войти
            </Button>
          </div>
          <p className="text-muted-foreground mt-2 text-[11px]">
            Ручной домен нужен, только если автопоиск недоступен из твоей сети. Следующий запрос уйдёт на него.
          </p>
        </>
      )}
    </section>
  ) : marker && !creds ? (
    /* Состояние 2: нет кредов в этом браузере при живом маркере — нода работает. */
    <section className="border-destructive/30 bg-destructive/[0.06] rounded-xl border p-4">
      <div className="flex flex-wrap items-center gap-2">
        <IconAlertTriangle className="text-destructive size-4" />
        <span className="text-destructive text-xs font-semibold tracking-wider uppercase">Управление приостановлено</span>
        <span className="text-foreground text-sm">— нужен повторный вход</span>
      </div>
      <p className="text-muted-foreground mt-1.5 text-xs">
        Нода {activeFlag || '🌐'} {activeMeta?.name || marker.country || ''} работает, слот не тронут
        {marker.email ? ` · ${marker.email}` : ''} · email и пароль не хранятся в этом браузере
      </p>
      <div className="mt-3 flex flex-wrap items-center gap-2">
        <Button size="sm" className="h-8 gap-1.5 text-xs" onClick={focusLoginForm}>
          <IconLogin className="size-3.5" />
          Войти снова
        </Button>
        <span className="text-muted-foreground text-[11px]">до этого — только редактор файла</span>
      </div>
    </section>
  ) : marker ? (
    /* Состояние 3 (штатное): подключённая нода. */
    <section className="border-border bg-card rounded-xl border p-4">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5">
        <span className="flex items-center gap-2">
          <span className="size-2.5 rounded-full bg-emerald-500" />
          <span className="text-xs font-semibold tracking-wider text-emerald-300 uppercase">Подключено</span>
        </span>
        <span className="text-xl leading-none">{activeFlag || '🌐'}</span>
        <span className="text-foreground text-base font-semibold">
          {activeMeta?.name || marker.country}
          {currentCountryMissing && (
            <Badge
              className="ml-2 bg-amber-500/15 px-2 align-middle text-[10px] font-medium text-amber-300"
              title="Страны нет в свежем списке RedShield — обнови «Страны и слоты»"
            >
              нет в новом списке
            </Badge>
          )}
          {nodePort > 0 && (
            <>
              {' '}
              · порт <span className="font-mono">{nodePort}</span>
            </>
          )}
        </span>
      </div>

      <p className="text-muted-foreground mt-1.5 text-xs">{heroSubline}</p>

      {list && (
        <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-2">
          <SlotSegments used={list.used_keys} max={list.max_keys} />
          <p className="text-muted-foreground hidden text-[11px] lg:block">
            слот = живой конфиг в кабинете: нода работает, пока занят слот · считаются и другие устройства
          </p>
        </div>
      )}

      <div className="mt-4 flex flex-wrap items-center gap-2">
        <Button
          size="default"
          variant="outline"
          className={cn(
            'text-foreground gap-2 text-sm',
            settingsDirty && 'border-amber-400/60 bg-amber-400/10 text-amber-300 ring-1 ring-amber-400/40'
          )}
          disabled={busy !== null || loading || !list || cdActive || currentCountryMissing}
          onClick={() => void reissue()}
          title={
            currentCountryMissing
              ? 'Активной страны нет в новом списке — сначала «Страны и слоты»'
              : cdActive
                ? `Доступно через ${cooldownSec} с`
                : 'Перевыпустить слот активной страны (сервер мог сменить адрес)'
          }
        >
          {busy === 'refresh' ? <IconLoader className="size-4 animate-spin" /> : <IconRefresh className="size-4" />}
          {busy === 'refresh' ? 'Перевыпускаю…' : 'Обновить ноду'}
          {busy !== 'refresh' && cdSuffix}
        </Button>

        <Button size="default" className="gap-2 text-sm" disabled={!list || !managed} onClick={focusCountries}>
          <IconArrowRight className="size-4" />
          Сменить страну
        </Button>

        <Button
          size="default"
          variant="outline"
          className="border-destructive/40 text-destructive hover:bg-destructive/10 gap-2 text-sm"
          disabled={busy !== null}
          onClick={() => setConfirmRemove(true)}
        >
          {busy === 'remove' ? <IconLoader className="size-4 animate-spin" /> : <IconTrash className="size-4" />}
          Убрать
        </Button>

        <span className="ml-1 flex items-center gap-1.5 text-[11px] text-amber-400">
          <IconAlertTriangle className="size-3" />
          убьёт ноду и освободит слот
        </span>
      </div>

      {hostToggles}
      {settingsDirty && (
        <div className="mt-3 flex items-center gap-2 border-t border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-300">
          <IconAlertTriangle className="size-4 shrink-0" />
          <span>Настройки хостов и фильтрации изменены — текущая нода работает по прежним. Нажми «Обновить ноду», чтобы применить.</span>
        </div>
      )}

      {heroAccountRow}
    </section>
  ) : (
    /* Состояние 4: не импортировано. */
    <section className="border-border bg-card rounded-xl border p-4">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5">
        <span className="flex items-center gap-2">
          <span className="bg-muted-foreground/50 size-2.5 rounded-full" />
          <span className="text-muted-foreground text-xs font-semibold tracking-wider uppercase">Не подключено</span>
        </span>
        <span className="text-foreground text-sm">
          {creds ? 'выбери страну ниже' : 'войди в аккаунт RedShield, чтобы увидеть страны и слоты'}
        </span>
      </div>

      {list && (
        <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-2">
          <p className="text-muted-foreground text-xs">
            домен <span className="text-foreground font-mono">{list.domain}</span>
            {list.paid_till && <> · подписка до {fmtDate(list.paid_till)}</>}
          </p>
          <SlotSegments used={list.used_keys} max={list.max_keys} />
        </div>
      )}

      {hostToggles}
      {heroAccountRow}
    </section>
  )

  return (
    <div
      ref={rootRef}
      className="absolute inset-x-0 top-2.5 bottom-4 scrollbar-thin overflow-y-auto px-2.5 pb-4 md:inset-y-4 md:pr-2 md:pb-0 md:pl-4"
    >
      {/* Дисклеймер: ОДНА amber-строка, полный текст под «подробнее» (п.J). */}
      <div className="mb-3 flex items-center gap-2 rounded-lg border border-amber-500/20 bg-amber-500/10 px-3 py-1.5 text-xs text-amber-500">
        <IconAlertTriangle className="size-3.5 shrink-0" />
        <p className={cn('min-w-0', !disclaimerOpen && 'truncate')}>
          <span className="font-semibold">Неофициальная реализация</span> —{' '}
          {disclaimerOpen ? FULL_DISCLAIMER : 'кабинетный API RedShield может меняться, включая ротацию доменов.'}
        </p>
        <button
          type="button"
          className="shrink-0 cursor-pointer text-amber-300 hover:text-amber-200"
          aria-expanded={disclaimerOpen}
          onClick={() => setDisclaimerOpen((v) => !v)}
        >
          <span className="underline decoration-dotted underline-offset-2">подробнее</span>{' '}
          <span aria-hidden>{disclaimerOpen ? '⌃' : '⌄'}</span>
        </button>
      </div>

      {STUB_MODE && (
        <div className="mb-3 rounded-lg border border-amber-500/20 bg-amber-500/10 px-3 py-2 text-xs text-amber-500">
          Прототип: данные API RedShield — локальные фабрикаторы (STUB_MODE). Сетевые запросы к кабинету не выполняются.
        </div>
      )}

      <div className="flex flex-col gap-3">
        {hero}

        {/* Персистентное «конфиг не записан, слот активен» (п.7 review / G). */}
        {writeFail && (
          <div className="border-destructive/30 bg-destructive/[0.06] flex flex-wrap items-center gap-2 rounded-xl border p-3">
            <IconAlertTriangle className="text-destructive size-4 shrink-0" />
            <p className="text-foreground min-w-0 flex-1 text-xs">
              Конфиг не записан: файл <span className="font-mono">{writeFail.fileName}</span> не сохранён, а слот{' '}
              <span className="font-mono" title={writeFail.slot}>
                «{writeFail.slot.slice(0, 8)}…»
              </span>{' '}
              активен в кабинете (занимает лимит {list?.max_keys ?? 10}).{' '}
              <span className="text-muted-foreground text-[11px]">
                Повтор перевыпустит конфиг (новый слот), старый неудачный слот уйдёт.
              </span>
            </p>
            <Button size="sm" className="h-8 gap-1.5 text-xs" disabled={busy !== null} onClick={() => void retryWrite()}>
              {busy === 'write' ? <IconLoader className="size-3.5 animate-spin" /> : <IconRefresh className="size-3.5" />}
              Перевыпустить
            </Button>
          </div>
        )}

        {/* Форма входа: email/пароль первыми, домен — под ссылкой (решение A), пароль не предзаполнен (п.14). */}
        {editCreds && (
          <section ref={loginFormRef} className="border-border bg-card rounded-xl border">
            <div className="border-border flex items-center gap-2 border-b px-3 py-2">
              <span className={SECTION_TITLE}>Вход в кабинет RedShield</span>
              {creds && (
                <span className="ml-auto flex items-center gap-1">
                  <Button
                    size="icon-xs"
                    variant="ghost"
                    aria-label="Вернуть сохранённые креды"
                    title="Вернуть сохранённые креды"
                    onClick={restoreCreds}
                  >
                    <IconRestore className="size-3.5" />
                  </Button>
                  <Button
                    size="xs"
                    variant="ghost"
                    onClick={() => {
                      restoreCreds()
                      setEditCreds(false)
                    }}
                  >
                    Отмена
                  </Button>
                </span>
              )}
            </div>

            <div className="flex flex-wrap gap-2 px-3 py-3">
              <Input
                value={emailInput}
                onChange={(event) => setEmailInput(event.target.value)}
                placeholder="email кабинета"
                aria-label="Email кабинета"
                className="min-w-40 flex-1 text-xs"
                spellCheck={false}
                autoComplete="username"
              />
              <Input
                value={passwordInput}
                onChange={(event) => setPasswordInput(event.target.value)}
                onKeyDown={(event) => {
                  if (event.key === 'Enter') void login()
                }}
                type="password"
                aria-label="Пароль"
                placeholder={creds ? 'пароль сохранён — пусто = без изменений' : 'пароль'}
                className="min-w-32 flex-1 text-xs"
                autoComplete="current-password"
              />
              <Button
                onClick={() => void login()}
                disabled={busy === 'login' || !emailInput.trim() || (!passwordInput && !creds)}
                size="default"
                className="min-w-[8rem] shrink-0 gap-1.5"
              >
                {busy === 'login' ? <IconLoader className="size-4 animate-spin" /> : <IconLogin className="size-4" />}
                {busy === 'login' ? 'Вхожу…' : 'Войти'}
              </Button>
            </div>

            {!showDomainField && (
              <div className="px-3 pb-2">
                <button
                  type="button"
                  className="text-muted-foreground hover:text-foreground cursor-pointer text-[11px] font-medium underline decoration-dotted underline-offset-2"
                  onClick={() => setShowDomainField(true)}
                >
                  Не заходит? Ввести домен вручную
                </button>
              </div>
            )}
            {showDomainField && (
              <div className="px-3 pb-3">
                <Input
                  value={domainInput}
                  onChange={(event) => setDomainInput(event.target.value)}
                  placeholder="домен кабинета (необязательно)"
                  className="w-64 max-w-full font-mono text-xs"
                  spellCheck={false}
                  autoComplete="off"
                  title="Пусто — домен определится автоматически (rsvlink → кандидаты → /domains)"
                />
              </div>
            )}

            <p className="text-muted-foreground border-border border-t px-3 py-2 text-[11px]">
              Email и пароль хранятся только в этом браузере (localStorage) и в HTTPS-запросах RedShield. В конфиги на роутере попадает
              только email без пароля.
            </p>
          </section>
        )}

        {/* Единая секция «Страны» (п.16: обновление списка работает в обоих режимах). */}
        <section ref={countriesRef} className="border-border bg-card rounded-xl border">
          <div className="border-border flex flex-wrap items-center gap-2 border-b px-3 py-2">
            <span className={SECTION_TITLE}>Страны{list && managed ? ` (${list.countries.length})` : ''}</span>
            {list && managed && listFetchedAt != null && (
              <Badge
                variant="secondary"
                className="px-2 text-[10px]"
                title="Список и слоты из локального кэша: панель открылась без запроса к API."
              >
                {cacheLabel(listFetchedAt)}
              </Badge>
            )}
            <Button
              size="xs"
              variant="ghost"
              className="ml-auto h-6 gap-1 px-2 text-xs"
              disabled={loading || busy !== null || !managed || cdActive}
              onClick={() => void loadList()}
              title={!managed ? 'Нужен вход в кабинет' : '1 запрос к API: свежий список стран и занятые слоты. Ноду не трогает.'}
            >
              {loading ? <IconLoader className="size-3 animate-spin" /> : <IconRefresh className="size-3" />}
              Страны и слоты{cdSuffix}
            </Button>
          </div>

          {!managed || !list ? (
            <div className="px-3 py-4">
              <p className="text-muted-foreground text-xs leading-relaxed">
                {managed
                  ? 'Список стран запрашивается один раз и хранится на устройстве — при повторном открытии панели API не нагружается.'
                  : 'Войди в аккаунт, чтобы получить список стран и управлять слотами. Импортированная нода в mihomo продолжает работать.'}
              </p>
            </div>
          ) : (
            <>
              {/* Sticky CTA-бар: порт + цена действия в слотах (решение B). */}
              <div className="border-border bg-card sticky top-0 z-10 flex min-h-12 flex-wrap items-center gap-2 border-b px-3 py-2">
                <span className="text-muted-foreground text-xs">Порт:</span>
                {ports.length > 0 ? (
                  <PortChips
                    ports={ports}
                    defaultPort={list.default_port}
                    value={activePort}
                    onPick={setPortChoice}
                    disabled={!managed || busy !== null}
                  />
                ) : (
                  <span className="text-[11px] text-amber-300">портов нет в списке — обнови «Страны и слоты»</span>
                )}

                <span className="ml-auto flex flex-wrap items-center justify-end gap-2">
                  {!managed ? (
                    <span className="text-muted-foreground text-[11px]">Войди в аккаунт, чтобы управлять странами и слотами</span>
                  ) : !marker ? (
                    <>
                      <label className="flex items-center gap-2">
                        <span className="text-muted-foreground shrink-0 text-[11px]">Файл с нодой:</span>
                        <input
                          value={filePath}
                          onChange={(event) => setFilePath(event.target.value)}
                          spellCheck={false}
                          aria-label="Путь к файлу с нодой"
                          className="bg-input-background border-border text-foreground focus:ring-ring h-8 w-56 min-w-0 rounded-md border px-2 font-mono text-[11px] outline-none focus:ring-1"
                        />
                      </label>
                      <Button
                        size="sm"
                        className="gap-1.5 text-xs"
                        disabled={!selectedCode || busy !== null || cdActive || !ports.length || slotsFull}
                        onClick={() => void applyImport()}
                        title={
                          slotsFull
                            ? `Все ${list.max_keys} слотов заняты — освободи место в кабинете RedShield`
                            : 'Создаст слот в кабинете и запишет файл провайдера (ноду можно будет убрать кнопкой «Убрать»)'
                        }
                      >
                        {busy === 'import' ? <IconLoader className="size-3.5 animate-spin" /> : <IconPlus className="size-3.5" />}
                        {busy === 'import' ? (
                          'Выпускаю…'
                        ) : selectedMeta ? (
                          <>
                            Импортировать
                            <span aria-hidden>{rsFlag(selectedMeta) || '🌐'}</span>
                            <span>
                              {selectedMeta.name} · займёт слот ({list.used_keys + 1}/{list.max_keys})
                            </span>
                          </>
                        ) : (
                          'Импортировать'
                        )}
                      </Button>
                    </>
                  ) : (
                    <>
                      <span className="text-muted-foreground text-[11px]">
                        {switchMeta && switchCode !== marker.country
                          ? 'ещё не переключено — станет текущей после нажатия'
                          : portDirty
                            ? 'ещё не применено — перевыпустит слот с новым портом'
                            : 'Выбери другую страну в списке, чтобы переключить'}
                      </span>
                      {/* Кнопки всегда смонтированы: без действия прячутся через invisible,
                          чтобы появление/исчезновение не меняло высоту бара (дерганье списка). */}
                      <Button
                        size="sm"
                        tabIndex={!(switchMeta && switchCode !== marker.country) && !portDirty ? -1 : undefined}
                        className={cn(
                          'gap-1.5 text-xs',
                          !(switchMeta && switchCode !== marker.country) && !portDirty && 'pointer-events-none invisible'
                        )}
                        disabled={
                          busy !== null ||
                          cdActive ||
                          !ports.length ||
                          (switchMeta && switchCode !== marker.country && slotsFull) ||
                          (portDirty && currentCountryMissing)
                        }
                        onClick={() => void (switchMeta && switchCode !== marker.country ? switchCountry() : reissue())}
                      >
                        {busy === 'switch' ? (
                          <IconLoader className="size-3.5 animate-spin" />
                        ) : busy === 'refresh' ? (
                          <IconLoader className="size-3.5 animate-spin" />
                        ) : (
                          <IconArrowRight className="size-3.5" />
                        )}
                        {busy === 'switch' ? (
                          'Переключаю…'
                        ) : busy === 'refresh' ? (
                          'Перевыпускаю…'
                        ) : switchMeta && switchCode !== marker.country ? (
                          <>
                            Переключить:
                            <span aria-hidden>{rsFlag(switchMeta) || '🌐'}</span>
                            <span>
                              {switchMeta.name} · {list.used_keys}/{list.max_keys} после
                            </span>
                          </>
                        ) : (
                          <>
                            Применить порт {activePort}
                            {cdSuffix}
                          </>
                        )}
                      </Button>
                      <Button
                        size="sm"
                        variant="ghost"
                        tabIndex={!(switchMeta && switchCode !== marker.country) && !portDirty ? -1 : undefined}
                        className={cn(
                          'gap-1 text-xs',
                          !(switchMeta && switchCode !== marker.country) && !portDirty && 'pointer-events-none invisible'
                        )}
                        disabled={busy !== null}
                        onClick={() =>
                          switchMeta && switchCode !== marker.country ? setSwitchCode(marker.country ?? '') : setPortChoice(null)
                        }
                      >
                        <IconX className="size-3.5" />
                        Отменить
                      </Button>
                    </>
                  )}
                </span>
              </div>

              {slotsFull && (
                <div className="border-border flex flex-wrap items-center gap-2 border-b bg-amber-500/10 px-3 py-2">
                  <IconAlertTriangle className="size-3.5 text-amber-400" />
                  <span className="text-xs text-amber-300">
                    Все {list.max_keys} слотов заняты — убери страну или освободи место в кабинете RedShield.
                  </span>
                </div>
              )}

              <CountryPicker
                countries={list.countries}
                value={marker ? switchCode : selectedCode}
                onChange={(code) => {
                  if (marker) setSwitchCode(code)
                  else setSelectedCode(code)
                }}
                currentCode={marker?.country ?? null}
                disabled={!managed}
                stuck={stuckSlots}
                onFreeSlot={(slot) => void resolveStuckSlot(slot)}
                freeDisabled={busy !== null}
              />

              <p className="text-muted-foreground border-border border-t px-3 py-2 text-[11px]">
                «Страны и слоты» — 1 запрос к API (кулдаун виден прямо на кнопке). Нода и слот при этом не трогаются. Поиск, страны и кэш —
                отсюда же, отдельного «Импорта» больше нет.
              </p>
            </>
          )}
        </section>

        {/* Файл конфигурации: сворачиваемая карточка ПОСЛЕ стран (решение I, одинаково на desktop/mobile). */}
        {marker && (
          <section className="border-border bg-card rounded-xl border">
            <button
              type="button"
              aria-expanded={editorOpen}
              className="flex w-full cursor-pointer flex-wrap items-center gap-2 px-3 py-2.5 text-left"
              onClick={() => setEditorOpen((v) => !v)}
            >
              {editorOpen ? (
                <IconChevronDown className="text-muted-foreground size-4" />
              ) : (
                <IconChevronRight className="text-muted-foreground size-4" />
              )}
              <span className={SECTION_TITLE}>Файл конфигурации</span>
              <span className="text-muted-foreground max-w-full truncate font-mono text-[11px]">{providerPath ?? '—'}</span>
              {fileDirty && <Badge className="bg-amber-500/15 px-2 text-[10px] font-medium text-amber-300">изменено</Badge>}
              <span className="text-muted-foreground ml-auto hidden text-[11px] lg:block">
                MTU, DNS — ручная доводка · «Обновить ноду» и «Переключить» перезапишут файл
              </span>
            </button>

            <div className={cn(!editorOpen && 'hidden')}>
              <div className="flex items-center gap-1.5 px-3 pb-1">
                <Button size="xs" variant="ghost" disabled={!fileDirty || fileSaving} onClick={loadFileIntoEditor}>
                  Сбросить
                </Button>
                <Button size="xs" disabled={!fileDirty || fileSaving || !providerPath} onClick={() => void saveFile()}>
                  {fileSaving && <IconLoader className="size-3 animate-spin" />}
                  Сохранить
                </Button>
              </div>

              {/* relative обязателен: корень CodeMirror — absolute inset-2.5 */}
              <div className="relative h-72 p-2">
                <Suspense
                  fallback={<div className="text-muted-foreground flex h-full items-center justify-center text-xs">Загружаю редактор…</div>}
                >
                  <CodeMirrorEditorLazy
                    ref={fileEditorRef}
                    onContentChange={(_content, dirty) => setFileDirty(dirty)}
                    onValidationChange={() => {}}
                    onReady={loadFileIntoEditor}
                  />
                </Suspense>
              </div>

              <p className="text-muted-foreground border-border border-t px-3 py-2 text-[11px]">
                МТU, DNS и другие параметры можно править вручную. «Обновить ноду» и «Переключить» перезапишут файл — ручные правки после
                них пропадут.
              </p>
            </div>
          </section>
        )}

        {!isRunning && (
          <p className="text-muted-foreground px-1 text-[11px]">
            Mihomo не запущен — пинг текущей ноды виден во вкладке «Селекторы», когда mihomo работает.
          </p>
        )}
      </div>

      {/* Диалог «файл существует»: любая отмена после созданного слота авто-освобождает его (п.6). */}
      <AlertDialog
        open={!!pendingWrite}
        onOpenChange={(o) => {
          if (o) return
          if (overwriteRef.current) {
            overwriteRef.current = false
            setPendingWrite(null)
          } else {
            void cancelPendingWrite()
          }
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Файл уже существует</AlertDialogTitle>
            <AlertDialogDescription>
              Файл «{pendingWrite?.fileName}» уже существует. Перезаписать его свежей нодой? При отмене только что созданный слот будет
              освобождён автоматически (лимит 10).
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Отмена</AlertDialogCancel>
            <AlertDialogAction
              onClick={async () => {
                const pw = pendingWrite
                if (!pw) return
                overwriteRef.current = true
                setPendingWrite(null)
                const result = await writeProviderFile(pw.built, true, pw.slotId, pw.country)
                if (result === 'error' && pw.slotId) addStuck(pw.slotId, pw.country ?? '')
              }}
            >
              Перезаписать
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* П.1: Esc/клик-вне/Отмена закрывают диалог (раньше гасились onOpenChange). */}
      <AlertDialog open={confirmRemove} onOpenChange={(o) => !o && setConfirmRemove(false)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Убрать страну из профиля?</AlertDialogTitle>
            <AlertDialogDescription>
              {/* П.13: пробелы вокруг id + tooltip с полным слотом. */}
              Нода «{activeMeta?.name || marker?.country}» будет удалена из config.yaml и файла провайдера, а слот{' '}
              {marker?.slot ? (
                <span title={marker.slot} className="font-mono">
                  «{marker.slot.slice(0, 8)}…»
                </span>
              ) : null}{' '}
              освобождён в кабинете RedShield. Конфиг перестанет работать сразу (ключ слота аннулируется).
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Отмена</AlertDialogCancel>
            <AlertDialogAction
              className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
              onClick={() => {
                setConfirmRemove(false)
                void removeCountry()
              }}
            >
              Убрать
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* П.5: битый YAML — честный confirm перед записью. */}
      <AlertDialog open={pendingYaml} onOpenChange={(o) => !o && setPendingYaml(false)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>YAML не разбирается</AlertDialogTitle>
            <AlertDialogDescription>
              Файл невалиден — mihomo может отказать в его загрузке и остаться на старой конфигурации. Сохранить как есть?
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Отмена</AlertDialogCancel>
            <AlertDialogAction
              className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
              onClick={() => {
                const content = fileEditorRef.current?.getValue() ?? ''
                setPendingYaml(false)
                void doSaveFile(content)
              }}
            >
              Сохранить как есть
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  )
}

export default RedShieldPanel
