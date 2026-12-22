# Импорт RedShield VPN — дизайн

Статус: черновик (22.12.2026). Прототип-образец: Amnezia Premium (`backend/src/amnezia_premium.rs`,
`frontend/src/lib/amneziaPremium.ts`, вкладка `AmneziaPremiumPanel`).
Интеграция неофициальная — в UI обязательно дисклеймер «неофициальная реализация»
(как в Amnezia Premium).

## 1. Цель

Добавить в XKeen UI получение per-country конфигураций RedShield VPN логином в личный
кабинет (email + пароль), по аналогии с «Импорт Amnezia Premium»: панель стран →
конфиг выбранной страны → outbound в mihomo.

Не цели MVP: WG/AWG/OpenVPN-конфиги (только VLESS/Reality), вход по коду устройства
(tv-code, требует реверса мобильного API), eSIM/платежи.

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
| `/xray/metadata` | GET | `{locations[],ports[],max_keys:10,img_path,home_country_codes[]}` |
| `/xray` | GET | список активных конфигов: `[{uuid,name,url,location_code,last_online}]` |
| `/xray/` | POST `{home_country_code,location_code,port,alt_hosts_flag}` | конфиг, поле `url` = готовая `vless://` (XTLS-Reality) |
| `/xray/{uuid}` | DELETE | освобождение слота |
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
| `POST /api/redshield/config` | конфиг страны: создать → забрать `url` → **сразу DELETE** | 2–3 POST/DELETE |
| `GET/PUT /api/redshield/list-cache` | кэш списка стран на устройстве (`XKEEN_CONF_DIR/redshield-list-cache.json`) | 0 |

Тело запросов несёт `{domain?, email, password, token?, ...}` — backend stateless
(как Amnezia: ключ живёт у фронтенда, backend — только агент + солвер). На 401 от
RSV backend один раз перелогинивается и повторяет запрос; повторный 401 — ошибка
фронтенду.

### Разрешение домена

1. `domain` из запроса (пользователь ввёл вручную в панели);
2. иначе публичная авторазведка: перебор встроенного списка кандидатов
   (`myrsv.live`, `my2.myrsv.info`, …) → первый ответивший `/domains` → канон из поля `my`;
3. кэш разрешённого домена в `redshield-list-cache.json` (продых, не API-запросы).

### Гигиена обращений (жёсткое правило пользователя — «не бомбить API»)

- логин — не чаще 1 раза за сессию фронтенда (токен туда возвращается и передаётся дальше);
- между запросами к RSV — пауза ≥ 1.5 с на стороне фронтенда (`acquireFetchSlot`,
  как в `amneziaPremium.ts`); backend ретраит только сетевые ошибки, 1 раз, backoff 3 с;
- на 429/`too_many_clients` — ретраев нет, человекочитаемая ошибка + cooldown;
- конфиг страны = строго create → get-url → delete; delete не отменяется ничем, при
  ошибке delete фронтенд показывает «слот может остаться занят» с подсказкой
  почистить в кабинете.

## 4. Frontend

- `frontend/src/lib/redshield.ts` — копия каркаса `amneziaPremium.ts`: cooldown-слоты,
  list-cache, типизация, **без stub-режима капчи** (её нет).
- Модалка `ImportRedShield.tsx`: домен (опц., placeholder «определить автоматически»),
  email, пароль, «Войти». Креды в localStorage (как ключ Amnezia), токен отдельно.
- Вкладка `RedShieldPanel.tsx` на странице mihomo (по образцу `AmneziaPremiumPanel`):
  список стран из metadata (флаг `img_path`+`img`, название), кнопка «Получить конфиг»
  → vless:// → **парсер из `xray-subscription-config.ts`** (уже понимает `vless://`)
  → outbound в профиль; индикатор занятости слотов (`max_keys`), бейдж «неофициально».
- Настройки: `plugins.redshield: bool` (вкладка «Плагины») + опц. `redshield_domain: String`
  (`backend/src/types.rs`, `PluginsSettings`).

## 5. Риски

- ротация доменов → лечится настройкой + авторазведкой (раздел 3);
- изменение схемы ответов (неофициальный API) → все схемы парсятся толерантно,
  ошибки — с русскими подсказками (маппинг по образцу `hint_for_error` из amnezia);
- лимит 10 слотов на аккаунт → ephemeral create/delete + явные сообщения;
- банят ли автоматический логин (ALTCHA по своей природе PoW-антибот, но лимит login
  per IP возможен) → cooldown на фронте; при 429 на login — мягкая ошибка, без retry-storm.

## 6. Этапы

1. Дизайн (этот документ) → PR (док).
2. Пробник живыми кредами → фикстуры реальных JSON → уточнение DTO здесь же (коммит в PR дизайна).
3. Backend: `redshield.rs` + routes + `plugins.redshield` + тесты; `cargo +nightly fmt/clippy/test`.
4. Frontend: lib + модалка + панель; `bun run build`, prettier.
5. Проверка на роутере (aarch64/mips сборка не затрагивается новых зависимостей — проверить cargo tree).
