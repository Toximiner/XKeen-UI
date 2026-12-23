/**
 * Данные прототипа «Импорт RedShield» (STUB_MODE в redshield.ts): живые формы
 * ответов кабинета RedShield, снятые пробником 22.12.2026 (docs/redshield-import.md,
 * раздел 7). Конфиг AWG 3.1 — реальный образец .conf (ключи заменены).
 */

export const STUB_LIST = {
  domain: 'my2.myrsv.info',
  paid_till: '2027-03-14',
  max_keys: 10,
  used_keys: 2,
  ports: [12968, 13000],
  default_port: 12968,
  countries: [
    { code: 'LT', name: 'Литва', host: 'lt.lopata.today', img: 'lt.svg', flag: '🇱🇹' },
    { code: 'LV', name: 'Латвия', host: 'lv.lopata.today', img: 'lv.svg', flag: '🇱🇻' },
    { code: 'DE', name: 'Германия', host: 'de.lopata.today', img: 'de.svg', flag: '🇩🇪' },
    { code: 'FI', name: 'Финляндия', host: 'fi.lopata.today', img: 'fi.svg', flag: '🇫🇮' },
    { code: 'PL', name: 'Польша', host: 'pl.lopata.today', img: 'pl.svg', flag: '🇵🇱' },
    { code: 'NL', name: 'Нидерланды', host: 'nl.lopata.today', img: 'nl.svg', flag: '🇳🇱' },
    { code: 'CH', name: 'Швейцария', host: 'ch.lopata.today', img: 'ch.svg', flag: '🇨🇭' },
    { code: 'SE', name: 'Швеция', host: 'se.lopata.today', img: 'se.svg', flag: '🇸🇪' },
    { code: 'TR', name: 'Турция', host: 'tr.lopata.today', img: 'tr.svg', flag: '🇹🇷' },
    { code: 'FR', name: 'Франция', host: 'fr.lopata.today', img: 'fr.svg', flag: '🇫🇷' },
    { code: 'GB', name: 'Великобритания', host: 'gb.lopata.today', img: 'gb.svg', flag: '🇬🇧' },
    { code: 'US', name: 'США', host: 'us.lopata.today', img: 'us.svg', flag: '🇺🇸' },
  ],
}

const B64 = (seed: string): string => {
  // Детерминированный 44-символьный «ключ» вида base64 (только для прототипа).
  let h = 0
  for (const c of seed) h = (h * 31 + c.charCodeAt(0)) >>> 0
  const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
  let out = ''
  for (let i = 0; i < 43; i++) {
    h = (h * 1103515245 + 12345) >>> 0
    out += chars[h % 64]
  }

  return `${out}=`
}

/** .conf AWG 3.1 в точной форме выдачи POST /awg3/dl/2 (образец — живой прогон). */
export function stubConf(code: string, port: number): string {
  return `[Interface]
PrivateKey = ${B64(`priv-${code}`)}
Address = 10.96.57.124/32, 2010:db0:6::a60:397c/128
DNS = 10.254.254.254
MTU = 1280
Jc = 6
Jmin = 26
Jmax = 52
S1 = 20
S2 = 20
S3 = 20
S4 = 20
H1 = 1
H2 = 2
H3 = 3
H4 = 4
HeaderProtectionKey = ${B64(`hp-${code}`)}
RandomTrailers = on
DisableCookies = on
KeepaliveTimeout = 5-15
RekeyAfterTime = 100-120
RekeyTimeout = 3-7
RejectAfterTime = 150-180
MaxHandshakeAttempts = 15-20

[Peer]
PublicKey = ${B64(`pub-${code}`)}
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = ${code.toLowerCase()}.lopata.today:${port}
`
}
