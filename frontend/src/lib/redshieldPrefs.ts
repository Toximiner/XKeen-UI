/**
 * Чистые (без браузера и store) выкладки тумблеров вкладки RedShield:
 * формула alt_hosts_flag и сравнение «применённые настройки vs текущие тумблеры».
 * Вынесено из redshield.ts, чтобы дергать из node-тестов без тяжёлых импортов.
 */

export interface RsHostPrefs {
  /** alt_hosts_flag: 0 — обычный, 1 — маскирующийся поддомен, 2 — доп. хосты. */
  alt: boolean
  additional: boolean
  ad: boolean
  tracker: boolean
  malware: boolean
}

export function altHostsFlag(p: RsHostPrefs): 0 | 1 | 2 {
  return p.alt ? (p.additional ? 2 : 1) : 0
}

/**
 * База сравнения для слотов БЕЗ записи применённых настроек (нода выпущена до
 * трекинга): так создаются все новые ноды — флаг 1, фильтры выкл.
 */
export const RS_DEFAULT_HOST_PREFS: RsHostPrefs = { alt: true, additional: false, ad: false, tracker: false, malware: false }

function samePrefs(a: RsHostPrefs, b: RsHostPrefs): boolean {
  return a.alt === b.alt && a.additional === b.additional && a.ad === b.ad && a.tracker === b.tracker && a.malware === b.malware
}

/**
 * Плашка «Настройки хостов и фильтрации изменены»: тумблеры отличаются от
 * применённых к активному слоту — нужен перевыпуск. Запись применённых
 * настроек относится к другому слоту (или её нет) — сравниваем с дефолтами.
 */
export function settingsDirtyFor(
  markerSlot: string | null | undefined,
  hostPrefs: RsHostPrefs,
  applied: { slot: string; prefs: RsHostPrefs } | null
): boolean {
  if (!markerSlot) return false
  const base = applied?.slot === markerSlot ? applied.prefs : RS_DEFAULT_HOST_PREFS
  return !samePrefs(base, hostPrefs)
}
