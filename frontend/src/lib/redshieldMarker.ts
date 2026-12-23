/**
 * Чистые маркерные утилиты RedShield: парсинг/запись BEGIN-строк и блоков
 * в config.yaml. Без зависимостей от store/fetch — тестируются через
 * `node --test tests/redshield-marker.test.mjs` без алиасов и Vite.
 * Публичный API переэкспортируется из `redshield.ts`.
 */

// ---------- Маркеры импорта в config.yaml ----------

export const MARKER_PREFIX = '# xkeen:redshield'
export const MARKER_END = `${MARKER_PREFIX} END`
export const MARKER_WARN = '# Не удаляйте строки-маркеры BEGIN/END — по ним выполняется автообновление импорта.'

/** Концевой маркер строки провайдера в `use:` группы — идемпотентность и удаление. */
export const USE_LINE_MARKER = '# xkeen:redshield use'

/** Флаг по ISO-коду страны (regional-indicator emoji). Не для кодов городов. */
export function countryFlag(code: string): string {
  const c = code.trim().slice(0, 2).toUpperCase()
  if (!/^[A-Z]{2}$/.test(c)) return ''

  return c
    .split('')
    .map((ch) => String.fromCodePoint(127397 + ch.charCodeAt(0)))
    .join('')
}

/** Флаг страны RedShield: приоритет — готовый `eflag` от API; фолбэк — ISO-код. */
export function rsFlag(meta: { code: string; flag?: string } | null | undefined): string {
  if (!meta) return ''
  if (meta.flag) return meta.flag

  return countryFlag(meta.code)
}

export interface MarkerInfo {
  domain: string | null
  email: string | null
  country: string | null
  slot: string | null
  port: number | null
}

/** BEGIN-строка: domain/email/country/slot/port. Пароля в конфиге нет и не будет. */
const BEGIN_LINE_RE = /^[ \t]*# xkeen:redshield BEGIN(?:\s|$)/
const END_LINE_RE = /^[ \t]*# xkeen:redshield END(?:\s|$)/

/** Одна BEGIN-строка → поля в любом порядке. «Голый» BEGIN (без domain и email,
 *  заголовок селектор-группы) — не маркер провайдера: возвращает null. */
function parseBeginLine(line: string): MarkerInfo | null {
  if (!BEGIN_LINE_RE.test(line)) return null
  const rest = line.slice(line.indexOf('BEGIN') + 'BEGIN'.length)
  const fields = new Map<string, string>()
  for (const m of rest.matchAll(/([A-Za-z]+):\s*(\S+)/g)) fields.set(m[1], m[2])
  if (!fields.has('domain') && !fields.has('email')) return null
  const portRaw = fields.get('port')

  return {
    domain: fields.get('domain') ?? null,
    email: fields.get('email') ?? null,
    country: fields.get('country') ?? null,
    slot: fields.get('slot') ?? null,
    port: portRaw && /^\d+$/.test(portRaw) ? Number(portRaw) : null,
  }
}

export function parseMarkerInfo(text: string): MarkerInfo | null {
  for (const line of text.split('\n')) {
    const info = parseBeginLine(line)
    if (info) return info
  }

  return null
}

export function markerBegin(info: Partial<MarkerInfo>): string {
  // П.22: случайный пробел из вставленного email не должен ломать маркерную строку.
  const clean = (v: string | null | undefined) => (v ?? '').replace(/\s+/g, '')
  const domain = clean(info.domain)
  const email = clean(info.email)
  let line = `${MARKER_PREFIX} BEGIN`
  if (domain) line += ` domain: ${domain}`
  if (email) line += ` email: ${email}`
  if (info.country) line += ` country: ${clean(info.country)}`
  if (info.slot) line += ` slot: ${clean(info.slot)}`
  if (info.port) line += ` port: ${info.port}`

  return line
}

export const MARKER_BLOCK_REGEX = /[ \t]*# xkeen:redshield BEGIN[^\n]*\n(?:.*\n)*?[ \t]*# xkeen:redshield END/g

/** Закрытые BEGIN…END блоки и незакрытые BEGIN без END: незакрытый блок
 *  считается до следующего BEGIN или конца файла (MARKER_BLOCK_REGEX сам по
 *  себе его не видит — поэтому здесь построчный разбор, а не regex). */
export function markerBlocks(text: string): string[] {
  const lines = text.split('\n')
  const out: string[] = []
  let start = -1
  for (let i = 0; i < lines.length; i++) {
    if (BEGIN_LINE_RE.test(lines[i])) {
      if (start >= 0) out.push(lines.slice(start, i).join('\n'))
      start = i
      continue
    }
    if (start >= 0 && END_LINE_RE.test(lines[i])) {
      out.push(lines.slice(start, i + 1).join('\n'))
      start = -1
    }
  }
  if (start >= 0) out.push(lines.slice(start).join('\n'))

  return out
}

export function replaceMarkerBlocks(text: string, blocks: { provider?: string; group?: string }): string {
  return text.replace(MARKER_BLOCK_REGEX, (match) => {
    if (match.includes('type: file') && blocks.provider) return blocks.provider
    if (match.includes('type: selector') && blocks.group) return blocks.group

    return match
  })
}

/** Убирает все следы импорта RedShield (блоки, use-строки, висячие заголовки).
 *  Симметрично stripMarkerBlocks из amneziaPremium — со своими маркерами.
 *  Незакрытый BEGIN без END тоже убирается: блоком считаются BEGIN и следующие
 *  отступные/комментарные/пустые строки до следующего топ-уровневого ключа. */
export function stripMarkerBlocks(text: string, providerName?: string): string {
  const kept: string[] = []
  let inUnclosed = false
  for (const line of text.replace(MARKER_BLOCK_REGEX, '').split('\n')) {
    if (BEGIN_LINE_RE.test(line)) {
      inUnclosed = true
      continue
    }
    if (inUnclosed) {
      const t = line.trim()
      if (t === '' || t.startsWith('#') || /^\s/.test(line)) continue
      inUnclosed = false
    }
    kept.push(line)
  }
  let lines = kept.filter((line) => !line.trimEnd().endsWith(USE_LINE_MARKER))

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

/** Обновляет BEGIN-строку (domain/email/country/slot/port), тело блоков не трогает.
 *  П.22: меняем только маркерную строку с полями (domain/email) — «голый» BEGIN
 *  селектор-группы остаётся нетронутым, даже если он в файле выше провайдера.
 *  Заменяется ВСЯ строка целиком (от начала до конца), а не только совпадение
 *  regex: хвосты после полей и поля в любом порядке не должны остаться висеть. */
export function updateMarkerLine(text: string, info: Partial<MarkerInfo>): string {
  const lines = text.split('\n')
  const idx = lines.findIndex((line) => parseBeginLine(line))
  if (idx < 0) return text
  lines[idx] = markerBegin(info)

  return lines.join('\n')
}
