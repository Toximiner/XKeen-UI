# Импорт RedShield VPN — дизайн

Статус: черновик (22.12.2026). Прототип-образец: Amnezia Premium (`backend/src/amnezia_premium.rs`,
`frontend/src/lib/amneziaPremium.ts`, вкладка `AmneziaPremiumPanel`).
Интеграция неофициальная — в UI обязательно дисклеймер «неофициальная реализация»
(как в Amnezia Premium).

## 1. Цель

Добавить в XKeen UI получение per-country конфигураций RedShield VPN логином в личный
кабинет (email + пароль), по аналогии с «Импорт Amnezia Premium»: панель стран →
конфиг выбранной страны → outbound в mihomo.

Не цели MVP: VLESS/Reality (эндпоинты `/xray/*` описаны ниже как второй этап), WG/AWG2/AWG3-варианты
(берём классический `awg` — он совпадает с нашим парсером junk-ключей), OpenVPN/PPTP, вход по коду
устройства (tv-code, требует реверса мобильного API), eSIM/платежи.

**MVP-протокол — AmneziaWG (`awg`)**: RedShield отдаёт классический AWG `.conf`
(INI `[Interface]/[Peer]` с junk-ключами `Jc/Jmin/Jmax/S1/S2/H1-H4`) — его целиком
переваривает существующий конвейер `parseAmneziaConfig` → `convertToMihomo`
(`frontend/src/lib/amnezia.ts`) из Amnezia Premium.

## 2. RedShield API (подтверждено 22.12.2026 живыми запросами)

База — кабинет (`my.redshieldvpn.com` и зеркала; **домены ротируются**). Публичный
`GET {base}/api/v1/domains` отвечает с любого живого хоста и указывает канонический:

```json
{"apps":"apps.pnforge.net","downloads":"downloads.pnforge.net",
 "my":"my2.myrsv.info","site":"new2.redshield.site"}
```

Требования к клиенту:
- **Браузерный User-Agent** — edge отдаёт 403 на `Python-urllib`/`curl`/дефолтный
  `reqwest` UA. Обязателен.
- Запросы: `Accept/Content-Type: application/json`, `X-RSV-Locale: ru`,
  `Authorization: Bearer <token>`, cookies same-origin (не критичны, токен в заголовке).

Эндпоинты (все под `/api/v1`):

| Эндпоинт | Метод/тело | Ответ (схемы TBD по пробнику) |
|---|---|---|
| `/domains` | GET, без токена | `{apps,downloads,my,site}` |
| `/captcha/altcha/challenge` | GET, без токена | `{algorithm:"SHA-256",challenge,maxnumber:100000,salt,signature}` |
| `/login` | POST `{email,password,altcha_response,recapcha_token:""}` | `{token}` |
| `/xray/metadata` | GET | *(этап 2, VLESS)* `{locations[],ports[],max_keys:10,...}` |
| `/awg/metadata` | GET | `{locations[],ports[],max_keys:10,img_path,...}` — список стран для AWG |
| `/awg` | GET | список активных AWG-конфигов (id для `dl/2`) |
| `/awg/` | POST `{name, location, port, country_blocks_vpn}` | создать конфиг (занимает слот) |
| `/awg/dl/2` | POST `{key:<id>, malware, ad, tracker}` | **текст `.conf` AWG** (полный, с приватным ключом) |
| `/awg/{id}` | DELETE *(схема подтверждения TBD)* | освобождение слота |
| `/xray/` | POST | *(этап 2)* конфиг c `url` = `vless://` |
| `/xray/{uuid}` | DELETE | *(этап 2)* освобождение слота |
| `/profile` | GET | аккаунт/подписка (для диагностики) |

ALTCHA — стандартный proof-of-work: подобрать `number ≤ maxnumber`, что
`sha256(salt ‖ number) == challenge`; `altcha_response = b64(JSON{algorithm,
challenge, number, salt, signature})`. ≤100k итераций — доли секунды, чистый Rust
(`sha2` уже в зависимостях backend — проверить, иначе `ring`/`sha2`).

## 3.Backend: `backend/src/redshield.rs`

Зеркало структуры `amnezia_premium.rs`: комментарии-документация с протоколом,
русские подсказки под ошибки, `#[cfg(test)] mod tests` (PoW-солвер, парсер ответа,
маппинг ошибок — на захардкоженных fixture с пробника).

### Маршруты (main.rs)

| Маршрут XKeen | Назначение | Бюджет запросов RSV |
|---|---|---|
| `POST /api/redshield/list` | список стран | 1 login (если нет токена) + 1 GET metadata |
| `POST /api/redshield/config` | конфиг страны: создать → `dl/2` → **автодобавление outbound в профиль mihomo**; слот **держится занятым**, пока конфиг в профиле | login (кэш) + 2 запроса |
| `POST /api/redshield/config/remove` | убрать страну из профиля: `DELETE /awg3/{id}` (слот освобождается) | +1 запрос |
| `GET/PUT /api/redshield/list-cache` | кэш списка стран на устройстве (`XKEEN_CONF_DIR/redshield-list-cache.json`) | 0 |

Тело запросов несёт `{domain?, email, password, token?, ...}` — backend stateless
(как Amnezia: ключ живёт у фронтенда, backend — только агент + солвер). На 401 от
RSV backend один раз перелогинивается и повторяет запрос; повторный 401 — ошибка
фронтенду.

### Разрешение домена (цепочка, без периодических зондов)

1. `domain` из настроек пользователя — задан вручную → никаких поисков;
2. кэш на устройстве (`redshield-list-cache.json`: рабочий домен + `my`-канон) —
   штатно стучимся туда, 0 поисковых запросов;
3. разведка (только сбой кэша или действие пользователя):
   a. `GET https://rsvlink.org/?r=1` → `Location:` 302 = текущий домен кабинета
      (официальный реферальный шортнер, подтверждено 22.12.2026);
   b. встроенный список кандидатов (`myrsv.live`, `my2.myrsv.info`, … — обновляется
      с релизами XKeen), первый ответивший;
   c. публичный `GET {живой}/api/v1/domains` → поле `my` = канон → в кэш;
4. всё мертво → ошибка с просьбой ввести домен вручную.

Различение сбоев: сетевая ошибка/таймаут → «домен мог смениться», разведка;
401 → домен рабочий, протух токен — только перелогин, без разведки.

### Гигиена обращений (жёсткое правило пользователя — «не бомбить API»)

- логин — не чаще 1 раза за сессию фронтенда (токен туда возвращается и передаётся дальше);
- между запросами к RSV — пауза ≥ 1.5 с на стороне фронтенда (`acquireFetchSlot`,
  как в `amneziaPremium.ts`); backend ретраит только сетевые ошибки, 1 раз, backoff 3 с;
- на 429/`too_many_clients` — ретраев нет, человекочитаемая ошибка + cooldown;
- слот живёт, пока жив конфиг: после `DELETE /awg3/{id}` ключ аннулируется и
  `.conf` в профиле перестаёт работать — поэтому слот освобождается только явным
  действием «в профиле ×» (убрать страну), а не после скачивания;
  при ошибке `DELETE` — та же страна помечается «слот в кабинете занять не удался»
  и повторный клик пробует освободить снова;
- при смене страны конфиги остальных остаются валидными (каждый со своим слотом,
  лимит 10 общий); идемпотентность: повторный `create` для уже «в профиле» страны
  блокируется на фронте;
- RedShield предлагает `awg`/`awg2`/`awg3` — MVP берёт `awg`; реальный `.conf` покажет,
  какой версии AWG он соответствует (`detectAmneziaVersion` классифицирует 1.0–3.1) —
  если окажется AWG2 (параметрыjunk-протокола v2), фронт использует соответствующую
  ветку конвертера либо AWG2 переносится на этап 2;

## 4. Frontend

- `frontend/src/lib/redshield.ts` — копия каркаса `amneziaPremium.ts`: cooldown-слоты,
  list-cache, типизация, **без stub-режима капчи** (её нет).
- Модалка `ImportRedShield.tsx`: домен (опц., placeholder «определить автоматически»),
  email, пароль, «Войти». Креды в localStorage (как ключ Amnezia), токен отдельно.
- Вкладка `RedShieldPanel.tsx` на странице mihomo (по образцу `AmneziaPremiumPanel`):
  список стран из metadata (флаг `img_path`+`img`, название), кнопка «Получить конфиг»
  → `.conf` → **`parseAmneziaConfig` + `convertToMihomo` из `frontend/src/lib/amnezia.ts`**
  (тот же путь, что у Amnezia Premium) → outbound в профиль; индикатор занятости слотов
  (`max_keys`), бейдж «неофициально».
- Настройки: `plugins.redshield: bool` (вкладка «Плагины») + опц. `redshield_domain: String`
  (`backend/src/types.rs`, `PluginsSettings`).

## 5. Риски

- ротация доменов → лечится настройкой + авторазведкой (раздел 3);
- изменение схемы ответов (неофициальный API) → все схемы парсятся толерантно,
  ошибки — с русскими подсказками (маппинг по образцу `hint_for_error` из amnezia);
- лимит 10 слотов → счётчик в «Аккаунте» = занятые слоты (N конфигов в профиле + чужие слоты из кабинета); при заполнении — понятная ошибка с подсказкой убрать страну;
- банят ли автоматический логин (ALTCHA по своей природе PoW-антибот, но лимит login
  per IP возможен) → cooldown на фронте; при 429 на login — мягкая ошибка, без retry-storm.

## 6. Этапы

1. Дизайн (этот документ) → PR (док).
2. ~~Пробник живыми кредами~~ **сделано 22.12.2026** — схемы зафиксированы в разделе 7.
3. Backend: `redshield.rs` + routes + `plugins.redshield` + тесты; **первым шагом — smoke-тест
   reqwest/rustls на живом `dl/2`** (см. раздел про TLS-фингерпринт); `cargo +nightly fmt/clippy/test`.
4. Frontend: lib + модалка + панель (макапы: `/tmp/opencode/redshield-mockups/`); `bun run build`, prettier.
5. Проверка на роутере (новые зависимости под aarch64/mips32 — контролировать cargo tree).

## 7. Живой прогон (22.12.2026, тестовый аккаунт) — подтвержденные схемы

- **AWG v1 закрыт RedShield**: `POST /awg/` → 400 «Создание конфигураций AmneziaWG 1
  больше не доступно. Используйте конфигуратор AmneziaWG 3.1». MVP = **`awg3`**.
- `POST /awg3/` `{name, location, port, alt_hosts_flag:0}` → 200
  `{id:<uuid>, ip, location, name, port, pub_key}` — id = uuid, он же ключ dl/2 (pub_key → 404).
- `POST /awg3/dl/2` `{key:<uuid>, malware:false, ad:false, tracker:false}` (строгие bool,
  числа → 400 с именем Go-структуры `PostAPIV1Awg3Dl2Body`) → текст `.conf`
  [Interface]/[Peer] с параметрами AWG 3.1 (Jc/Jmin/Jmax/S1-S4/H1-H4,
  HeaderProtectionKey, RandomTrailers, DisableCookies, KeepaliveTimeout=5-15,
  RekeyAfterTime, RejectAfterTime, MaxHandshakeAttempts). Образец:
  `/tmp/opencode/rsv-resp/awg3_conf_sample.txt`. Все параметры уже поддерживает
  `frontend/src/lib/amnezia.ts` (детект версии + маппинг на mihomo).
- `DELETE /awg3/{uuid}` → `{ok:true}`.
- `GET /awg3/metadata` → `{locations:[{code:"LT",eflag:"🇱🇹",host:"lt.lopata.today",
  img, name, name_ru}], ports:[{default:true,port:12968},{port:13000}], max_keys:10,
  img_path:"https://img.094u89gcmvhjb.xyz/img/flag/", flag, home_country_codes,
  country_blocks_vpn}` — 38 локаций; host отдаётся сразу (можно показывать до создания).
- `GET /profile` → `{email, gdpr_state, vpn_login, vpn_password}` ( vpn_* — креды
  рукописной настройки, не светить в UI).
- Логин: 1 попытка с PoW-решением → `{token}` (96 символов).

### ⚠ Пустой `{"Reader":{}}` из `dl/2` — это контент-негосиация, НЕ TLS (исправлено 22.12.2026)

Изначальная гипотеза была «edge деградирует по TLS-фингерпринту» (python urllib
всегда получал 200 `{"Reader":{}}`, curl — полный `.conf`). Живой тест
`backend/examples/redshield_tls_smoke.rs` доказал настоящую причину: **`dl/2` с
заголовком `Accept: application/json` отвечает JSON-шаблоном `{"Reader":{}}`
вместо рендеренного `.conf`** — тот же rustls без этого заголовка получает полный
конфиг. Python urllib присылал Accept всегда; curl — нет. TLS-стек менять НЕ нужно:
штатный `reqwest 0.12 + rustls-tls` проходит насквозь (браузерный UA обязателен —
403 без него это отдельный, настоящий UA-гейт). В `redshield.rs`: `dl/2` вызывается
без Accept, валидация ответа `trim_start().starts_with("[Interface]")`, при шаблоне —
ошибка без ретраев + best-effort удаление своего слота. Инструмент:
`RSV_TOKEN=… [RSV_BASE=…] cargo +nightly run --release --example redshield_tls_smoke`
(создаёт свой слот, забирает конфиг, удаляет свой id, сверяет список до/после).
