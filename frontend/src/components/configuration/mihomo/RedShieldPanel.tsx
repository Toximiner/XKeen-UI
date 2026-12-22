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
import { RadioGroup, RadioGroupItem } from '@/components/ui/radio-group'
import {
  IconAlertTriangle,
  IconArrowRight,
  IconLoader,
  IconLock,
  IconLogin,
  IconLogout,
  IconPlus,
  IconRefresh,
  IconRestore,
  IconSearch,
  IconTrash,
  IconX,
} from '@tabler/icons-react'
import { Suspense, useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import type { Config } from '@/lib/types'
import { cn } from '@/lib/utils'
import { lazyLoad } from '@/lib/loader'
import type { CodeMirrorRef } from '@/components/configuration/CodeMirror'
import {
  acquireFetchSlot,
  addProviderToUseList,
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

const EGRESS_NOTE = 'Адрес сервера в конфиге может меняться без уведомления — если нода перестала работать, нажми «Обновить».'

/** Креды кабинета — только localStorage браузера: в config.yaml попадают email/domain,
 *  пароль не записывается ни в один файл роутера. */
interface StoredCreds {
  domain: string
  email: string
  password: string
}

const CREDS_KEY = 'redshi…unts'

function loadCreds(): StoredCreds | null {
  try {
    const raw = localStorage.getItem(CREDS_KEY)
    if (!raw) return null
    const p = JSON.parse(raw) as Partial<StoredCreds>
    if (!p?.email || !p?.password) return null

    return { domain: p.domain ?? '', email: p.email, password: p.password }
  } catch {
    return null
  }
}

function storeCreds(c: StoredCreds) {
  try {
    localStorage.setItem(CREDS_KEY, JSON.stringify(c))
  } catch {
    // приватный режим — креды живут до перезагрузки вкладки
  }
}

function wipeCreds() {
  try {
    localStorage.removeItem(CREDS_KEY)
  } catch {
    // не критично
  }
}

/** Список стран: поиск + собственный скролл. Строка действий (topAction) закреплена вверху. */
function CountryPicker({
  countries,
  value,
  onChange,
  currentCode,
  topAction,
}: {
  countries: RsCountryMeta[]
  value: string
  onChange: (code: string) => void
  /** Код активной страны (помечается «текущая», клик по ней снимает выбор). */
  currentCode?: string | null
  topAction?: ReactNode
}) {
  const [query, setQuery] = useState('')
  const searchRef = useRef<HTMLInputElement>(null)

  useEffect(() => {
    setQuery('')
  }, [currentCode])

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase()
    if (!q) return countries

    return countries.filter((c) => c.name.toLowerCase().includes(q) || c.code.toLowerCase().includes(q))
  }, [countries, query])

  return (
    <>
      {/* h-9 (без py): высота строки жёстко постоянна — замена подсказки на кнопку не сдвигает список. */}
      {topAction && <div className="border-border flex h-9 items-center border-b px-3">{topAction}</div>}

      <div className="px-3 pt-2">
        <div className="relative">
          <IconSearch className="text-muted-foreground pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2" />
          <Input
            ref={searchRef}
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            placeholder="Поиск по странам…"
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

      <div className="mt-2 max-h-72 scrollbar-thin overflow-y-auto">
        <RadioGroup value={value} onValueChange={onChange} className="gap-0">
          {filtered.map((c) => {
            const isCurrent = c.code === currentCode
            const isSelected = c.code === value
            const flag = countryFlag(c.code)
            const hasPending = value !== '' && value !== currentCode
            const clearsSelection = hasPending && (isCurrent || isSelected)

            return (
              <label
                key={c.code}
                className="border-border hover:bg-muted/30 flex cursor-pointer items-center gap-3 border-b px-3 py-1.5 last:border-b-0"
                // preventDefault — чтобы label не передал клик в радио (иначе выбор «вернулся» бы после сброса).
                onClick={
                  clearsSelection
                    ? (event) => {
                        event.preventDefault()
                        onChange('')
                      }
                    : undefined
                }
                title={
                  clearsSelection
                    ? isCurrent
                      ? 'Кликни, чтобы вернуться к текущей стране'
                      : 'Кликни ещё раз, чтобы отменить выбор'
                    : undefined
                }
              >
                <RadioGroupItem value={c.code} disabled={isCurrent && !hasPending} />

                <span className="text-lg leading-none">{flag || '🌐'}</span>

                <span className={cn('flex-1 truncate text-sm', isCurrent && 'font-semibold')}>{c.name}</span>

                <span className="text-muted-foreground hidden max-w-40 truncate font-mono text-[11px] xl:block">{c.host}</span>

                {isCurrent && (
                  <Badge className="border-emerald-500/30 bg-emerald-500/15 px-2 text-[10px] font-medium text-emerald-300">текущая</Badge>
                )}
              </label>
            )
          })}
        </RadioGroup>

        {filtered.length === 0 && <p className="text-muted-foreground px-3 py-6 text-center text-xs">Ничего не найдено</p>}
      </div>
    </>
  )
}

/** Чипы порта (AWG3: 12968 default / 13000). */
function PortChips({
  ports,
  value,
  onChange,
  disabled,
}: {
  ports: number[]
  value: number
  onChange: (p: number) => void
  disabled: boolean
}) {
  return (
    <>
      {ports.map((p, i) => (
        <button
          key={p}
          type="button"
          disabled={disabled}
          onClick={() => onChange(p)}
          className={cn(
            'rounded-md border px-2 py-0.5 font-mono text-[11px] disabled:opacity-50',
            p === value ? 'border-primary text-primary bg-primary/10' : 'border-input text-muted-foreground hover:bg-muted/30'
          )}
        >
          {p}
          {i === 0 ? ' default' : ''}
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
  const [passwordInput, setPasswordInput] = useState(creds?.password ?? '')
  const [editCreds, setEditCreds] = useState(!creds)

  const [list, setList] = useState<RsListResult | null>(null)
  const [loading, setLoading] = useState(false)
  const [applying, setApplying] = useState(false)
  const [busy, setBusy] = useState<null | 'login' | 'refresh' | 'switch' | 'remove'>(null)
  const [selectedCode, setSelectedCode] = useState('')
  const [switchCode, setSwitchCode] = useState('')
  const [pendingPick, setPendingPick] = useState(false)
  const [port, setPort] = useState(0) // 0 — не выбран: дефолт из metadata
  const [filePath, setFilePath] = useState(DEFAULT_NODE_FILE)
  const [pendingWrite, setPendingWrite] = useState<{ fileName: string; built: BuiltBlocks } | null>(null)
  const [confirmRemove, setConfirmRemove] = useState(false)

  const [fileDirty, setFileDirty] = useState(false)
  const [fileSaving, setFileSaving] = useState(false)
  const fileEditorRef = useRef<CodeMirrorRef>(null)
  const fileDirtyRef = useRef(false)
  fileDirtyRef.current = fileDirty

  const configText = useMemo(() => {
    const idx = configs.findIndex((c) => c.file.endsWith('/config.yaml') || c.file === 'config.yaml')

    return idx >= 0 ? configs[idx].content : ''
  }, [configs])

  const marker = useMemo(() => parseMarkerInfo(configText), [configText])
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

  const ports = list?.ports ?? []
  const activePort = port || list?.default_port || ports[0] || 0

  const activeMeta = list?.countries.find((c) => c.code === marker?.country) ?? null
  const activeFlag = countryFlag(marker?.country ?? '')

  const guardCooldown = useCallback(
    (action: string): boolean => {
      if (acquireFetchSlot()) return true
      showToast(
        `${action} будет доступен через ${Math.ceil(cooldownLeftMs() / 1000)} с. Мы обращаемся к API RedShield редко, чтобы не нагружать сервис.`,
        'warning'
      )

      return false
    },
    [showToast]
  )

  /** Токен сессии: живой state или тихий логин по сохранённым кредам (1 POST). */
  const ensureAuth = useCallback(async (): Promise<RsAuth | null> => {
    if (auth) return auth
    const c =
      creds ??
      (domainInput.trim() && emailInput.trim() && passwordInput
        ? { domain: domainInput.trim(), email: emailInput.trim(), password: passwordInput }
        : null)
    if (!c) {
      showToast('Сначала войди в аккаунт RedShield (секция «Аккаунт»).', 'error')

      return null
    }
    const r = await rsLogin(c)
    const a: RsAuth = { domain: r.domain, token: r.token }
    setAuth(a)
    if (!creds) setCreds(c)
    storeCreds(c)

    return a
  }, [auth, creds, domainInput, emailInput, passwordInput, showToast])

  /** «Войти»: 1 POST (ALTCHA решает backend). Креды — только в localStorage браузера. */
  const login = useCallback(async () => {
    const email = emailInput.trim()
    if (!email || !passwordInput) {
      showToast('Заполни email и пароль.', 'error')

      return
    }
    if (!guardCooldown('Вход')) return
    setBusy('login')
    try {
      const c: StoredCreds = { domain: domainInput.trim(), email, password: passwordInput }
      const r = await rsLogin(c)
      setCreds(c)
      storeCreds(c)
      setAuth({ domain: r.domain, token: r.token })
      setEditCreds(false)
      showToast(`Вошёл: ${email}`, 'success')
      const res = await rsList(c, { domain: r.domain, token: r.token })
      void saveListCache(email, res)
      setList(res)
      setPort(0)
    } catch (e) {
      showToast(e instanceof Error ? e.message : 'Не удалось войти в RedShield', 'error')
    } finally {
      setBusy(null)
    }
  }, [emailInput, passwordInput, domainInput, guardCooldown, showToast])

  /** «Выйти»: забыть креды/токен в этом браузере. Импорт в mihomo НЕ трогается —
   *  нода и занятый слот остаются работать, управляться будут после нового входа. */
  const logout = useCallback(() => {
    wipeCreds()
    setCreds(null)
    setAuth(null)
    setEditCreds(true)
    setPasswordInput('')
    showToast('Аккаунт забыт в этом браузере. Нода в mihomo продолжает работать; для управления войди снова.', 'success')
  }, [showToast])

  /** Список стран + слоты: 1 GET. */
  const loadList = useCallback(
    async (silent = false) => {
      if (!silent && !guardCooldown('Обновление списка')) return
      setLoading(true)
      try {
        const a = await ensureAuth()
        if (!a) return
        const c = creds as StoredCreds
        const res = await rsList(c, a)
        void saveListCache(c.email, res)
        setList(res)
        if (marker?.country && !res.countries.some((x) => x.code === marker.country)) {
          showToast(`Активная страна «${marker.country}» больше не в списке`, 'error')
        }
      } catch (e) {
        if (!silent) showToast(e instanceof Error ? e.message : 'Не удалось получить список стран', 'error')
      } finally {
        setLoading(false)
      }
    },
    [guardCooldown, ensureAuth, creds, marker, showToast]
  )

  // Автпоказ списка при наличии импорта: сначала кэш на устройстве (F5-безопасно,
  // 0 запросов), при пустом кэше и сохранённых кредах — один тихий запрос.
  const autoKeyRef = useRef<string | null>(null)
  const loadListRef = useRef(loadList)
  useEffect(() => {
    loadListRef.current = loadList
  }, [loadList])

  useEffect(() => {
    const key = marker ? (creds?.email ?? marker.email) : null
    if (!key || autoKeyRef.current === key) return
    autoKeyRef.current = key

    let cancelled = false

    void (async () => {
      const cached = await fetchListCache(key)
      if (cancelled) return
      if (cached) {
        setList(cached.list)
        setSelectedCode(cached.list.countries[0]?.code ?? '')

        return
      }
      if (!creds || cooldownLeftMs() > 0) return
      await loadListRef.current(true)
    })()

    return () => {
      cancelled = true
    }
  }, [marker, creds])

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

  const writeProviderFile = useCallback(
    async (built: BuiltBlocks, existing: boolean) => {
      const res = await fetch('/api/configs', {
        method: existing ? 'PUT' : 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ file: built.filePath, content: built.fileContent }),
      })
      const data = (await res.json().catch(() => null)) as { error?: string } | null

      // Бэкенд всегда отвечает HTTP 200: статус — в success/error тела, не в status-коде.
      if (data?.error || !res.ok) {
        if (!existing && data?.error === 'File already exists') {
          setPendingWrite({ fileName: built.filePath.split('/').pop() ?? '', built })

          return
        }
        showToast(data?.error ?? `Не удалось сохранить файл (HTTP ${res.status})`, 'error')

        return
      }

      applyBlocksToConfig({ provider: built.provider, group: built.group, providerName: built.providerName })
      onConfigSaved(built.filePath, built.fileContent)
      onPersistConfig?.()
      showToast(`Файл ${built.filePath.split('/').pop()} сохранён, провайдер добавлен в config.yaml, mihomo перезагрузился.`, 'success')
    },
    [applyBlocksToConfig, onConfigSaved, onPersistConfig, showToast]
  )

  const emailForMarker = () => creds?.email ?? marker?.email ?? ''

  /** «Импортировать»: конфиг страны (create + dl/2) → файл провайдера → блоки.
   *  Слот остаётся занятым (освободится только «Убрать»). */
  const applyImport = useCallback(async () => {
    const country = list?.countries.find((c) => c.code === selectedCode)
    if (!list || !country) {
      showToast('Выбери страну', 'error')

      return
    }
    if (!filePath.trim()) {
      showToast('Укажите путь для файла с нодой', 'error')

      return
    }
    if (!guardCooldown('Запрос к RedShield')) return

    setApplying(true)
    try {
      const a = await ensureAuth()
      if (!a) return
      const c = creds as StoredCreds
      const res = await rsConfig(c, a, country.code, activePort)
      let built: BuiltBlocks
      try {
        built = buildBlocks({
          marker: { domain: a.domain, email: emailForMarker(), country: country.code, slot: res.slot_id, port: res.port },
          country: { code: country.code, name: country.name },
          ini: res.ini,
          filePath: filePath.trim(),
        })
      } catch (e) {
        showToast(`Не удалось сконвертировать конфиг: ${e instanceof Error ? e.message : 'неизвестная ошибка'}`, 'error')

        return
      }
      setAuth(res.auth)
      setList((prev) => (prev ? { ...prev, used_keys: res.used_keys } : prev))
      setPendingPick(false)
      void writeProviderFile(built, false)
    } catch (e) {
      showToast(e instanceof Error ? e.message : 'Не удалось получить конфиг RedShield', 'error')
    } finally {
      setApplying(false)
    }
  }, [list, selectedCode, filePath, activePort, guardCooldown, ensureAuth, creds, writeProviderFile, showToast])

  /** Перезапись файла ноды + BEGIN-строки (страна/slot/port) без касания тел блоков. */
  const applyCountry = useCallback(
    async (slotId: string, newCountry: string, newPort: number, ini: string): Promise<boolean> => {
      if (!marker || !providerPath) return false
      let built: BuiltBlocks
      try {
        built = buildBlocks({
          marker: { domain: auth?.domain ?? marker.domain, email: emailForMarker(), country: newCountry, slot: slotId, port: newPort },
          country: { code: newCountry, name: list?.countries.find((c) => c.code === newCountry)?.name ?? newCountry },
          ini,
          filePath: providerPath,
        })
      } catch (e) {
        showToast(`Не удалось сконвертировать конфиг: ${e instanceof Error ? e.message : 'неизвестная ошибка'}`, 'error')

        return false
      }

      const res = await fetch('/api/configs', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ file: built.filePath, content: built.fileContent }),
      })
      const data = (await res.json().catch(() => null)) as { error?: string } | null
      if (data?.error || !res.ok) {
        showToast(data?.error ?? `Не удалось сохранить файл (HTTP ${res.status})`, 'error')

        return false
      }

      onConfigSaved(built.filePath, built.fileContent)
      // Тело провайдера не меняется — только BEGIN-строка (slot/port могли смениться).
      const fresh = findConfigText()
      onReplaceConfigText(
        updateMarkerLine(fresh, {
          domain: auth?.domain ?? marker.domain,
          email: emailForMarker(),
          country: newCountry,
          slot: slotId,
          port: newPort,
        })
      )
      onPersistConfig?.()

      return true
    },
    [marker, providerPath, auth, list, onReplaceConfigText, onConfigSaved, onPersistConfig, showToast]
  )

  /** «Обновить» / «Применить порт»: перевыпуск слота активной страны (новый конфиг,
   *  старый слот удаляется после успеха). 2 POST + 1 DELETE. */
  const reissue = useCallback(async () => {
    if (!marker?.country || busy) return
    if (!guardCooldown('Запрос к RedShield')) return
    setBusy('refresh')
    try {
      const a = await ensureAuth()
      if (!a) return
      const c = creds as StoredCreds
      const res = await rsConfig(c, a, marker.country, activePort, marker.slot ?? undefined)
      const ok = await applyCountry(res.slot_id, marker.country, res.port, res.ini)
      if (ok) {
        setAuth(res.auth)
        setList((prev) => (prev ? { ...prev, used_keys: res.used_keys } : prev))
        showToast(`Конфиг «${activeMeta?.name ?? marker.country}» перевыпущен (порт ${res.port}), mihomo перезагрузился.`, 'success')
      }
    } catch (e) {
      showToast(e instanceof Error ? e.message : 'Не удалось обновить конфиг', 'error')
    } finally {
      setBusy(null)
    }
  }, [marker, busy, guardCooldown, ensureAuth, creds, activePort, applyCountry, activeMeta, showToast])

  /** «Переключить»: новый слот новой страны, старый освобождается (replace_slot_id). */
  const switchCountry = useCallback(async () => {
    if (!marker || !switchCode || switchCode === marker.country || busy) return
    if (!guardCooldown('Запрос к RedShield')) return
    setBusy('switch')
    try {
      const a = await ensureAuth()
      if (!a) return
      const c = creds as StoredCreds
      const res = await rsConfig(c, a, switchCode, activePort, marker.slot ?? undefined)
      const ok = await applyCountry(res.slot_id, switchCode, res.port, res.ini)
      if (ok) {
        setAuth(res.auth)
        setList((prev) => (prev ? { ...prev, used_keys: res.used_keys } : prev))
        const meta = list?.countries.find((x) => x.code === switchCode)
        setSwitchCode('')
        showToast(`Переключено на ${countryFlag(switchCode) || '🌐'} ${meta?.name || switchCode}. mihomo перезагрузился.`, 'success')
      }
    } catch (e) {
      showToast(e instanceof Error ? e.message : 'Не удалось переключить страну', 'error')
    } finally {
      setBusy(null)
    }
  }, [marker, switchCode, busy, guardCooldown, ensureAuth, creds, activePort, applyCountry, list, showToast])

  /** «Убрать страну»: DELETE слота + провайдер/нода/marker из конфигов. Порядок:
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
      if (marker.slot && creds) {
        try {
          const a = await ensureAuth()
          if (a) {
            const r = await rsRemove(creds, a, marker.slot)
            setList((prev) => (prev ? { ...prev, used_keys: r.used_keys } : prev))
          }
        } catch {
          showToast('Слот в кабинете RedShield не освобождён — освободи вручную (иначе кончится лимит 10).', 'warning')
        }
      } else if (marker.slot) {
        showToast('Слот в кабинете RedShield не освобождён (нет кредитов) — освободи вручную в разделе «AmneziaWG 3.1».', 'warning')
      }
      setSwitchCode('')
      setSelectedCode('')
      showToast('Страна убрана из профиля.', 'success')
    } finally {
      setBusy(null)
    }
  }, [marker, busy, providerPath, creds, onReplaceConfigText, onPersistConfig, onRemoveConfigFile, ensureAuth, showToast])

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

  const saveFile = useCallback(async () => {
    if (!providerPath || !fileEditorRef.current) return
    const content = fileEditorRef.current.getValue()
    setFileSaving(true)
    try {
      const res = await fetch('/api/configs', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ file: providerPath, content }),
      })
      const data = (await res.json().catch(() => null)) as { error?: string } | null
      if (data?.error || !res.ok) {
        showToast(data?.error ?? `Не удалось сохранить файл (HTTP ${res.status})`, 'error')

        return
      }
      fileEditorRef.current.setSavedContent(content)
      setFileDirty(false)
      onConfigSaved(providerPath, content)
      showToast('Файл сохранён. Примените конфигурацию, чтобы изменения вступили в силу.', 'success')
    } catch (e) {
      showToast(e instanceof Error ? e.message : 'Не удалось сохранить файл', 'error')
    } finally {
      setFileSaving(false)
    }
  }, [providerPath, onConfigSaved, showToast])

  const selectedMeta = list?.countries.find((c) => c.code === selectedCode) ?? null
  const switchMeta = list?.countries.find((c) => c.code === switchCode) ?? null
  const portDiffers = !!marker && activePort !== (marker.port ?? list?.default_port ?? 0)

  return (
    <div className="absolute inset-x-0 top-2.5 bottom-4 scrollbar-thin overflow-y-auto px-2.5 pb-4 md:inset-y-4 md:pr-2 md:pb-0 md:pl-4">
      {/* Дисклеймер: неофициальная реализация — виден всегда, в любом состоянии панели. */}
      <div className="mb-3 flex items-start gap-2 rounded-lg border border-amber-500/20 bg-amber-500/10 px-3 py-2 text-xs text-amber-500">
        <IconAlertTriangle className="mt-0.5 size-3.5 shrink-0" />

        <p className="leading-relaxed">
          <span className="font-semibold">Неофициальная реализация.</span> Данный функционал не является продуктом RedShield VPN: мы не
          связаны с разработчиками RedShield VPN и не получаем от них поддержки. Кабинетный API неофициальный и может меняться (включая
          ротацию доменов). Вы используете его исключительно на свой страх и риск, вплоть до блокировки аккаунта.
        </p>
      </div>

      {STUB_MODE && (
        <div className="mb-3 rounded-lg border border-amber-500/20 bg-amber-500/10 px-3 py-2 text-xs text-amber-500">
          Прототип: данные API RedShield — локальные фабрикаторы (STUB_MODE). Сетевые запросы к кабинету не выполняются.
        </div>
      )}

      <div className="flex flex-col gap-3">
        {/* Аккаунт */}
        <section className="border-border bg-card rounded-lg border">
          <div className="border-border flex flex-wrap items-center gap-2 border-b px-3 py-2">
            <span className="text-xs font-semibold tracking-wider uppercase">Аккаунт</span>

            {list?.paid_till && (
              <Badge variant="secondary" className="px-2 text-[10px]">
                до {list.paid_till.slice(0, 10)}
              </Badge>
            )}
            {(auth?.domain || list?.domain) && (
              <Badge variant="secondary" className="max-w-64 truncate px-2 font-mono text-[10px]" title={auth?.domain ?? list?.domain}>
                {auth?.domain ?? list?.domain}
              </Badge>
            )}

            {marker && (
              <Button
                size="sm"
                variant="ghost"
                className="ml-auto h-6 gap-1 px-2 text-xs"
                disabled={loading || applying || busy !== null}
                onClick={() => void loadList()}
                title="Свежий список стран и занятые слоты (1 запрос к API). Ноду не трогает."
              >
                {loading ? <IconLoader className="size-3 animate-spin" /> : <IconRefresh className="size-3" />}
                Перезагрузить конфигурацию API
              </Button>
            )}
          </div>

          {creds && !editCreds ? (
            <div className="flex flex-wrap items-center gap-x-3 gap-y-2 px-3 py-3">
              <div className="min-w-0">
                <p className="truncate text-sm font-medium">Вы вошли как {creds.email}</p>
                <p className="text-muted-foreground truncate text-xs">
                  домен {creds.domain || 'определится автоматически'} · токен активен до «Выйти»
                </p>
              </div>

              {list && (
                <div className="ml-auto">
                  <SlotSegments used={list.used_keys} max={list.max_keys} />
                </div>
              )}

              <div className={cn('flex items-center gap-1.5', !list && 'ml-auto')}>
                <Button size="sm" variant="ghost" className="h-6 gap-1 px-2 text-xs" onClick={() => setEditCreds(true)}>
                  Изменить
                </Button>
                <Button
                  size="sm"
                  variant="ghost"
                  className="h-6 gap-1 px-2 text-xs"
                  disabled={busy !== null}
                  onClick={logout}
                  title="Забыть креды в этом браузере (нода в mihomo продолжит работать)"
                >
                  <IconLogout className="size-3" />
                  Выйти
                </Button>
              </div>
            </div>
          ) : (
            <>
              <div className="flex flex-wrap gap-2 px-3 py-3">
                <Input
                  value={domainInput}
                  onChange={(event) => setDomainInput(event.target.value)}
                  placeholder="домен кабинета (необязательно)"
                  className="w-52 font-mono text-xs"
                  spellCheck={false}
                  title="Пусто — домен определится автоматически (rsvlink → кандидаты → /domains)"
                />
                <Input
                  value={emailInput}
                  onChange={(event) => setEmailInput(event.target.value)}
                  placeholder="email кабинета"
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
                  placeholder="пароль"
                  className="min-w-32 flex-1 text-xs"
                  autoComplete="current-password"
                />

                <Button
                  onClick={() => void login()}
                  disabled={busy === 'login' || !emailInput.trim() || !passwordInput}
                  size="sm"
                  className="min-w-[8rem] shrink-0 gap-1.5"
                >
                  {busy === 'login' ? <IconLoader className="size-4 animate-spin" /> : <IconLogin className="size-4" />}
                  {busy === 'login' ? 'Вхожу…' : 'Войти'}
                </Button>

                {creds && editCreds && (
                  <Button
                    size="sm"
                    variant="ghost"
                    className="shrink-0"
                    onClick={() => setEditCreds(false)}
                    title="Вернуть сохранённые креды"
                  >
                    <IconRestore className="size-4" />
                  </Button>
                )}
              </div>

              <p className="text-muted-foreground border-border border-t px-3 py-2 text-[11px]">
                Email и пароль хранятся только в этом браузере (localStorage) и в HTTPS-запросах RedShield. В конфиги на роутере попадает
                только email без пароля.
              </p>
            </>
          )}
        </section>

        {/* Импорт (пока маркеров нет) */}
        {!marker && list && (
          <section className="border-border bg-card rounded-lg border">
            <div className="border-border flex items-center gap-2 border-b px-3 py-2">
              <span className="text-xs font-semibold tracking-wider uppercase">Импорт</span>

              <span className="text-muted-foreground text-[11px]">нода хранится в отдельном файле (proxy-provider)</span>
            </div>

            <div className="px-3 pt-3">
              <label className="flex items-center gap-2">
                <span className="text-muted-foreground shrink-0 text-xs">Файл с нодой:</span>
                <input
                  value={filePath}
                  onChange={(event) => setFilePath(event.target.value)}
                  spellCheck={false}
                  className="border-border bg-background focus:ring-ring min-w-0 flex-1 rounded-md border px-2 py-1.5 font-mono text-xs outline-none focus:ring-1"
                />
              </label>
            </div>

            {/* CTA закреплена вверху: кнопка всегда видна, не прячется под списком. */}
            <div className="border-border mt-2 flex h-9 items-center gap-2 border-b px-3">
              {ports.length > 0 && <PortChips ports={ports} value={activePort} onChange={setPort} disabled={applying} />}

              {applying && (
                <span className="text-muted-foreground ml-auto flex items-center gap-2 text-xs">
                  <IconLoader className="size-3.5 animate-spin" />
                  Запрашиваю конфиг {selectedMeta ? `«${selectedMeta.name}»` : '…'} — создаю слот и забираю .conf…
                </span>
              )}

              <Button
                size="sm"
                className={cn('gap-1.5 text-xs', !applying && 'ml-auto')}
                disabled={!selectedCode || loading || applying}
                onClick={() => void applyImport()}
              >
                <IconPlus className="size-3.5" />
                Импортировать{selectedMeta ? ` (${countryFlag(selectedMeta.code)})` : ''}
              </Button>
            </div>

            {pendingPick && <p className="px-3 pt-2 text-xs text-amber-300/90">Прежний импорт удалён — выбери страну заново.</p>}
            <CountryPicker
              countries={list.countries}
              value={selectedCode}
              onChange={(code) => {
                setSelectedCode(code)
                setPendingPick(false)
              }}
            />
          </section>
        )}

        {/* Текущая страна */}
        {marker && (
          <section className="border-border bg-card rounded-lg border">
            <div className="border-border flex items-center gap-2 border-b px-3 py-2">
              <span className="text-xs font-semibold tracking-wider uppercase">Текущая страна</span>

              <Badge className="border-emerald-500/30 bg-emerald-500/15 px-2 text-[10px] font-medium text-emerald-300">активна</Badge>
            </div>

            <div className="flex flex-wrap items-center gap-x-3 gap-y-2 px-3 py-3">
              <span className="text-3xl leading-none">{activeFlag || '🌐'}</span>

              <div className="min-w-0">
                <p className="truncate text-sm font-medium">{activeMeta?.name || marker.country}</p>

                <p className="text-muted-foreground truncate font-mono text-xs">
                  {providerPath ?? '—'}
                  {marker.port ? ` · порт ${marker.port}` : ''}
                  {list?.paid_till ? ` · до ${list.paid_till.slice(0, 10)}` : ''}
                </p>
              </div>

              <div className="ml-auto flex flex-wrap items-center gap-2">
                <Button
                  size="sm"
                  variant="outline"
                  className="gap-1.5 text-xs"
                  disabled={busy !== null || loading || !list}
                  title={
                    portDiffers
                      ? `Перевыпустить слот с портом ${activePort}`
                      : 'Перевыпустить слот активной страны (сервер мог сменить адрес)'
                  }
                  onClick={() => void reissue()}
                >
                  {busy === 'refresh' ? <IconLoader className="size-3.5 animate-spin" /> : <IconRefresh className="size-3.5" />}
                  {portDiffers && busy !== 'refresh' ? `Применить порт ${activePort}` : 'Обновить'}
                </Button>

                <Button
                  size="sm"
                  variant="outline"
                  className="border-destructive/30 text-destructive hover:bg-destructive/10 gap-1.5 text-xs"
                  disabled={busy !== null}
                  onClick={() => setConfirmRemove(true)}
                >
                  {busy === 'remove' ? <IconLoader className="size-3.5 animate-spin" /> : <IconTrash className="size-3.5" />}
                  Убрать
                </Button>
              </div>
            </div>

            <p className="text-muted-foreground border-border border-t px-3 py-2 text-[11px]">{EGRESS_NOTE}</p>
          </section>
        )}

        {/* Файл конфигурации | Страны — поровну (50/50) */}
        {marker && (
          <div className="grid items-start gap-3 lg:grid-cols-2">
            <section className="border-border bg-card rounded-lg border">
              <div className="border-border flex flex-wrap items-center gap-2 border-b px-3 py-2">
                <span className="text-xs font-semibold tracking-wider uppercase">Файл конфигурации</span>

                {fileDirty && <Badge className="bg-amber-500/10 px-2 text-[10px] text-amber-500">изменено</Badge>}

                <span className="ml-auto flex items-center gap-1.5">
                  <Button
                    size="sm"
                    variant="ghost"
                    className="h-6 gap-1 px-2 text-xs"
                    disabled={!fileDirty || fileSaving}
                    onClick={loadFileIntoEditor}
                  >
                    Сбросить
                  </Button>

                  <Button
                    size="sm"
                    className="h-6 gap-1 px-2.5 text-xs"
                    disabled={!fileDirty || fileSaving || !providerPath}
                    onClick={() => void saveFile()}
                  >
                    {fileSaving && <IconLoader className="size-3 animate-spin" />}
                    Сохранить
                  </Button>
                </span>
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
                МТU, DNS и другие параметры можно править вручную. «Обновить» и «Переключить» перезапишут файл — ручные правки после них
                пропадут.
              </p>
            </section>

            <section className="border-border bg-card rounded-lg border">
              <div className="border-border flex flex-wrap items-center justify-between gap-2 border-b px-3 py-2">
                <span className="text-xs font-semibold tracking-wider uppercase">Страны{list ? ` (${list.countries.length})` : ''}</span>

                {list && (
                  <Button
                    size="sm"
                    variant="ghost"
                    className="h-6 gap-1 px-2 text-xs"
                    disabled={busy !== null || loading}
                    onClick={() => void loadList()}
                  >
                    {loading ? <IconLoader className="size-3 animate-spin" /> : <IconRefresh className="size-3" />}
                    Перезагрузить
                  </Button>
                )}
              </div>

              {!list ? (
                <p className="text-muted-foreground px-3 py-4 text-xs leading-relaxed">
                  Список стран запрашивается один раз и хранится в файле на устройстве — при повторном открытии панели API не нагружается.
                  {creds ? ' Если список не появился, нажми «Перезагрузить» (1 запрос).' : ' Войди в аккаунт, чтобы получить список.'}
                </p>
              ) : (
                <CountryPicker
                  countries={list.countries}
                  value={pendingPick ? switchCode : switchCode || marker.country || ''}
                  onChange={(code) => {
                    setSwitchCode(code)
                    setPendingPick(false)
                  }}
                  currentCode={marker.country}
                  topAction={
                    switchMeta && switchCode !== marker.country ? (
                      <div className="flex w-full items-center gap-2">
                        <Button
                          size="sm"
                          className="flex-1 gap-1.5 text-xs"
                          disabled={busy !== null || loading}
                          onClick={() => void switchCountry()}
                        >
                          {busy === 'switch' ? <IconLoader className="size-3.5 animate-spin" /> : <IconArrowRight className="size-3.5" />}
                          {busy === 'switch' ? 'Переключаю…' : `Переключить на ${switchMeta.name} (${activePort})`}
                        </Button>
                        <Button
                          size="sm"
                          variant="ghost"
                          className="shrink-0 gap-1 text-xs"
                          disabled={busy !== null}
                          onClick={() => setSwitchCode('')}
                        >
                          <IconX className="size-3.5" />
                          Отменить
                        </Button>
                      </div>
                    ) : (
                      <>
                        <span className="text-muted-foreground text-[11px]">
                          {portDiffers
                            ? `Порт выбран ниже — «Применить порт» перевыпустит слот.`
                            : 'Выбери другую страну, чтобы переключить'}
                        </span>
                        {ports.length > 1 && (
                          <span className="ml-auto flex items-center gap-1.5">
                            <IconLock className="text-muted-foreground size-3" />
                            <PortChips ports={ports} value={activePort} onChange={setPort} disabled={busy !== null} />
                          </span>
                        )}
                      </>
                    )
                  }
                />
              )}
            </section>
          </div>
        )}

        {!isRunning && (
          <p className="text-muted-foreground px-1 text-[11px]">
            Mihomo не запущен — пинг текущей ноды виден во вкладке «Селекторы», когда mihomo работает.
          </p>
        )}
      </div>

      <AlertDialog open={!!pendingWrite} onOpenChange={(o) => !o && setPendingWrite(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Файл уже существует</AlertDialogTitle>
            <AlertDialogDescription>Файл «{pendingWrite?.fileName}» уже существует. Перезаписать его свежей нодой?</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Отмена</AlertDialogCancel>
            <AlertDialogAction
              onClick={() => {
                if (pendingWrite) void writeProviderFile(pendingWrite.built, true)
                setPendingWrite(null)
              }}
            >
              Перезаписать
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <AlertDialog open={confirmRemove} onOpenChange={(o) => !o && !confirmRemove && setConfirmRemove(false)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Убрать страну из профиля?</AlertDialogTitle>
            <AlertDialogDescription>
              Нода «{activeMeta?.name || marker?.country}» будет удалена из config.yaml и файла провайдера, а слот{' '}
              {marker?.slot ? ` «${marker.slot.slice(0, 8)}…»` : ''}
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
    </div>
  )
}

export default RedShieldPanel
