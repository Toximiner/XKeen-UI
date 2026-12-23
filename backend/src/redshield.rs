//! Утилита «Импорт RedShield»: логин в кабинет → per-country AWG3-конфиги
//! (дизайн и подтверждённые живыми запросами схемы — docs/redshield-import.md).
//!
//! Неформальный API кабинета (базовый путь `/api/v1`, домены ротируются):
//! - GET `/domains` — публичный (без токена), поле `my` = канонический домен;
//! - GET `/captcha/altcha/challenge` → `{algorithm:"SHA-256",challenge,maxnumber,salt,signature}`;
//!   ALTCHA — proof-of-work: подобрать `number <= maxnumber`, что
//!   `sha256(salt ‖ decimal(number)) == challenge`, решение уходит в `/login`
//!   как base64(JSON{algorithm,challenge,number,salt,signature});
//! - POST `/login` `{email,password,altcha_response,recapcha_token:""}` → `{token}`
//!   (Bearer для остальных запросов);
//! - GET `/awg3/metadata` → `{locations:[{code,name,name_ru,host,img}],ports:[{port,default}],max_keys}`;
//!   GET `/awg3` — список активных слотов (len = used_keys); GET `/subscription` → `{paid_till}`;
//! - POST `/awg3/` `{name,location,port,alt_hosts_flag}` → `{id}` (0 — обычный
//!   `*.superbhost.xyz`, 1 — маскирующийся поддомен, 2 — доп. альтернативные хосты);
//!   POST `/awg3/dl/2` `{key:<id>,malware,ad,tracker}` (строгие bool) → текст `.conf` AWG 3.1;
//!   DELETE `/awg3/{id}` → `{ok:true}` (слот освобождается, ключ аннулируется).
//!
//! Браузерный User-Agent ОБЯЗАТЕЛЕН (edge отдаёт 403 на curl/дефолтный reqwest UA).
//! `dl/2` устроен как контент-негосиация: запрос с `Accept: application/json`
//! получает 200 с пустым JSON-шаблоном `{"Reader":{}}` вместо рендеренного
//! `.conf` (это НЕ TLS-фингерпринт — проверено 22.12.2026,
//! examples/redshield_tls_smoke.rs). Поэтому `dl/2` зовётся без Accept, а ответ
//! валидируется префиксом `[Interface]`; ретраев нет.
//!
//! Гигиена обращений («не бомбить API», раздел 3 дизайна): backend stateless,
//! фоновых зондов нет, запросы только по действию handler'а. На 401 — ровно
//! один перелогин (если в теле есть email/password) и один повтор, повторный
//! 401 — ошибка. Сетевая ошибка — максимум 1 ретрай с backoff 3 с; на 429
//! ретраев нет. Цепочка домена (без периодических проверок): домен из запроса →
//! кэш на устройстве (`redshield-domain-cache.json`) → 302 с rsvlink.org →
//! встроенные кандидаты → канон `my` из `/domains` (с проверкой живости).

use axum::Json;
use axum::http::StatusCode;
use base64::Engine;
use reqwest::Method;
use reqwest::header::LOCATION;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Duration;

/// Браузерный UA: без него edge RedShield отвечает 403 (проверено живыми запросами).
const USER_AGENT: &str =
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(25);
/// Короткий таймаут для зондов живости домена в разведке (редкий путь).
const PROBE_TIMEOUT: Duration = Duration::from_secs(8);
/// Backoff единственного ретрая сетевой ошибки.
const NET_RETRY_BACKOFF: Duration = Duration::from_secs(3);
/// Официальный реферальный шортнер: 302 с него указывает текущий домен кабинета.
const RSVLINK_URL: &str = "https://rsvlink.org/?r=1";
/// Встроенные зеркала кабинета (обновляются с релизами XKeen).
const CANDIDATE_DOMAINS: &[&str] = &["myrsv.live", "my2.myrsv.info"];
/// Имя создаваемого конфига в кабинете (слот опознаётся по нему + id).
const CONFIG_NAME: &str = "xkeen";
/// Потолок перебора ALTCHA (штатно maxnumber = 100000; защита от дурацких ответов).
const POW_LIMIT: u64 = 1_000_000;
/// id слота идёт в URL-путь — принимаем только безопасный набор символов uuid-подобных id.
const SLOT_ID_MAX_LEN: usize = 64;

/// Общий клиент RedShield: браузерный UA + таймаут, пересоздавать незачем.
fn http() -> &'static reqwest::Client {
    static C: OnceLock<reqwest::Client> = OnceLock::new();
    C.get_or_init(|| {
        reqwest::Client::builder()
            .user_agent(USER_AGENT)
            .timeout(REQUEST_TIMEOUT)
            .build()
            .unwrap_or_else(|_| {
                // Запасной путь не должен терять инварианты (UA/таймаут) —
                // иначе edge отдаст 403, а запрос зависнет без таймаута.
                reqwest::Client::builder()
                    .user_agent(USER_AGENT)
                    .timeout(REQUEST_TIMEOUT)
                    .build()
                    .unwrap_or_else(|_| reqwest::Client::new())
            })
    })
}

/// Клиент для rsvlink.org: редиректы НЕ разворачиваем — нужен сам 302 и его Location.
fn http_no_follow() -> &'static reqwest::Client {
    static C: OnceLock<reqwest::Client> = OnceLock::new();
    C.get_or_init(|| {
        reqwest::Client::builder()
            .user_agent(USER_AGENT)
            .timeout(PROBE_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_else(|_| {
                reqwest::Client::builder()
                    .user_agent(USER_AGENT)
                    .timeout(PROBE_TIMEOUT)
                    .redirect(reqwest::redirect::Policy::none())
                    .build()
                    .unwrap_or_else(|_| reqwest::Client::new())
            })
    })
}

type FetchError = (StatusCode, Json<Value>);

fn error(message: &str) -> FetchError {
    (StatusCode::BAD_REQUEST, Json(json!({ "error": message })))
}

/// Внутренний результат низкоуровневого запроса: 401 отделён от прочих ошибок,
/// чтобы wrapper перелогина различал «протух токен» и «кабинет отказал».
enum RsvError {
    Fail(FetchError),
    Unauthorized,
}

// ---------- Разрешение домена кабинета ----------
// Цепочка из дизайна (раздел 3): ручной домен → кэш устройства → разведка
// (rsvlink 302 → кандидаты → канон `my`). Разведка — только при промахе кэша.

fn domain_cache_path() -> PathBuf {
    PathBuf::from(crate::types::XKEEN_CONF_DIR).join("redshield-domain-cache.json")
}

/// Приводит ввод пользователя/кэша/Location к голому хосту (`https://X/path` → `x`).
fn normalize_domain(raw: &str) -> Option<String> {
    let s = raw.trim();
    let s = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
        .unwrap_or(s);
    let host = s
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .trim()
        .trim_end_matches('.');
    if host.is_empty()
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'))
    {
        return None;
    }
    Some(host.to_ascii_lowercase())
}

/// Кэш последнего рабочего домена — простая строка с хостом (свой формат файла).
async fn read_domain_cache() -> Option<String> {
    let raw = tokio::fs::read_to_string(domain_cache_path()).await.ok()?;
    normalize_domain(&raw)
}

async fn write_domain_cache(host: &str) {
    let path = domain_cache_path();
    if let Some(parent) = path.parent() {
        let _ = tokio::fs::create_dir_all(parent).await;
    }
    let _ = tokio::fs::write(path, host).await;
}

/// Публичный `GET /api/v1/domains` с хоста — живость + канон за один запрос.
async fn domains_doc(host: &str) -> Option<Value> {
    let resp = http()
        .get(format!("https://{host}/api/v1/domains"))
        .timeout(PROBE_TIMEOUT)
        .header("Accept", "application/json")
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    resp.json::<Value>().await.ok()
}

/// Хост из 302 `https://rsvlink.org/?r=1` — официальный указатель текущего домена.
async fn rsvlink_host() -> Option<String> {
    let resp = http_no_follow().get(RSVLINK_URL).send().await.ok()?;
    if !resp.status().is_redirection() {
        return None;
    }
    let loc = resp.headers().get(LOCATION)?.to_str().ok()?;
    let url = reqwest::Url::parse(loc)
        .or_else(|_| reqwest::Url::parse(&format!("https://{loc}")))
        .ok()?;
    url.host_str().and_then(normalize_domain)
}

/// Хост кабинета по цепочке разрешения (без ретраев и фоновых зондов).
/// Возвращает `(хост, ручной ли был домен)` — ручной домен НЕ пишется в кэш:
/// одноразово введённый (в т.ч. lookalike) не должен стать доверенным кэшем.
async fn resolve_domain(requested: Option<&str>) -> Result<(String, bool), FetchError> {
    // 1) Ручной домен — доверяем как есть, без поисков и пробников.
    if let Some(raw) = requested.map(str::trim).filter(|s| !s.is_empty()) {
        return normalize_domain(raw)
            .map(|host| (host, true))
            .ok_or_else(|| error("Некорректный домен кабинета — проверь адрес."));
    }
    // 2) Кэш рабочего домена на устройстве — 0 поисковых запросов в штатном режиме.
    if let Some(cached) = read_domain_cache().await {
        return Ok((cached, false));
    }
    // 3) Разведка (только промах кэша): rsvlink 302 → кандидаты; канон `my` —
    //    если он жив, иначе остаёмся на проверенном хосте.
    let mut candidates: Vec<String> = Vec::new();
    if let Some(h) = rsvlink_host().await {
        candidates.push(h);
    }
    candidates.extend(CANDIDATE_DOMAINS.iter().map(|h| (*h).to_string()));
    for host in candidates {
        let Some(doc) = domains_doc(&host).await else {
            continue;
        };
        let mut chosen = host;
        if let Some(my) = doc.get("my").and_then(Value::as_str).and_then(normalize_domain)
            && my != chosen
            && domains_doc(&my).await.is_some()
        {
            chosen = my;
        }
        write_domain_cache(&chosen).await;
        return Ok((chosen, false));
    }
    Err(error(
        "Не удалось определить домен кабинета RedShield (rsvlink.org и известные зеркала не ответили — возможно, домен сменился). Укажи домен вручную в окне входа.",
    ))
}

// ---------- ALTCHA proof-of-work ----------

/// Разбор hex-строки (challenge) в байты; None — не hex.
fn parse_hex(s: &str) -> Option<Vec<u8>> {
    if s.is_empty() || s.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for pair in s.as_bytes().chunks(2) {
        let hi = char::from(pair[0]).to_digit(16)?;
        let lo = char::from(pair[1]).to_digit(16)?;
        out.push((hi * 16 + lo) as u8);
    }
    Some(out)
}

/// Перебор `number` от 0 до min(maxnumber, POW_LIMIT): sha256(salt ‖ decimal) == challenge.
fn solve_pow(challenge: &str, salt: &str, maxnumber: u64) -> Option<u64> {
    let want = parse_hex(challenge.trim())?;
    for number in 0..=maxnumber.min(POW_LIMIT) {
        let digest = Sha256::digest(format!("{salt}{number}").as_bytes());
        if digest.as_slice() == want.as_slice() {
            return Some(number);
        }
    }
    None
}

/// Компактный JSON-пейлоад altcha (порядок ключей — как в спецификации ALTCHA).
fn altcha_payload(algorithm: &str, challenge: &str, number: u64, salt: &str, signature: &str) -> String {
    json!({
        "algorithm": algorithm,
        "challenge": challenge,
        "number": number,
        "salt": salt,
        "signature": signature,
    })
    .to_string()
}

/// `altcha_response` для `/login`: base64(STANDARD) от компактного JSON-пейлоада.
fn altcha_response(algorithm: &str, challenge: &str, number: u64, salt: &str, signature: &str) -> String {
    base64::engine::general_purpose::STANDARD
        .encode(altcha_payload(algorithm, challenge, number, salt, signature))
        .to_string()
}

// ---------- Транспорт кабинета ----------

/// Сессия вызова: базовый адрес + креды (для перелогина) + текущий Bearer-токен.
struct Rsv {
    base: String,
    email: Option<String>,
    password: Option<String>,
    token: Option<String>,
}

impl Rsv {
    fn new(domain_or_base: &str, email: Option<String>, password: Option<String>, token: Option<String>) -> Self {
        let base = if domain_or_base.starts_with("http") {
            domain_or_base.trim_end_matches('/').to_string()
        } else {
            format!("https://{}", domain_or_base.trim_end_matches('/'))
        };
        Self {
            base,
            email,
            password,
            token,
        }
    }

    /// Один запрос с ретраем сетевой ошибки (1 раз, backoff 3 с). 401 выделяется
    /// в RsvError::Unauthorized, 429 — «подождите минуту» без ретраев.
    /// `accept_json=false` — для текстовых эндпоинтов (`dl/2`): кабинет отдаёт
    /// `dl/2` в виде JSON-шаблона `{"Reader":{}}` всякому запросе с
    /// `Accept: application/json` (контент-негосиация, НЕ TLS-фингерпринт —
    /// см. пример examples/redshield_tls_smoke.rs).
    async fn raw(
        &self, method: Method, path: &str, body: Option<&Value>, accept_json: bool,
    ) -> Result<reqwest::Response, RsvError> {
        let url = format!("{}{path}", self.base);
        // Ретрай — только идемпотентные запросы: GET/DELETE и read-подобный POST dl/2.
        // POST /awg3/ (создание слота) и POST /login не ретраим: при таймауте сервер
        // мог уже создать слот/выдать токен — повтор осиротит первый слот.
        let retryable = matches!(method, Method::GET | Method::DELETE) || path == "/api/v1/awg3/dl/2";
        let mut attempts = 0u8;
        loop {
            let mut req = http().request(method.clone(), &url).header("X-RSV-Locale", "ru");
            if accept_json {
                req = req.header("Accept", "application/json");
            }
            if let Some(token) = self.token.as_deref() {
                req = req.bearer_auth(token);
            }
            if let Some(body) = body {
                req = req.json(body);
            }
            match req.send().await {
                Ok(resp) => {
                    let status = resp.status();
                    if status == StatusCode::UNAUTHORIZED {
                        return Err(RsvError::Unauthorized);
                    }
                    if status == StatusCode::TOO_MANY_REQUESTS {
                        return Err(RsvError::Fail(error(
                            "RedShield ограничил частоту запросов (429). Подождите ~минуту и повтори.",
                        )));
                    }
                    if !status.is_success() {
                        return Err(RsvError::Fail(upstream_error(resp).await));
                    }
                    return Ok(resp);
                }
                Err(_) if attempts == 0 && retryable => {
                    attempts += 1;
                    tokio::time::sleep(NET_RETRY_BACKOFF).await;
                }
                Err(e) => {
                    // Дохлый домен в кэше не должен удерживать разведку заложником:
                    // сбрасываем кэш — следующая попытка пройдет всю цепочку заново.
                    let _ = tokio::fs::remove_file(domain_cache_path()).await;
                    return Err(RsvError::Fail(error(&format!(
                        "Сервер RedShield недоступен: {e}. Возможно, домен кабинета сменился — проверь сеть или укажи домен вручную.",
                    ))));
                }
            }
        }
    }

    /// Bearer-запрос с перелогин-политикой: 401 → ровно один перелогин (если в
    /// теле запроса были креды) и один повтор; повторный 401 — ошибка. Никаких
    /// иных ретраев и никакой разведки домена (401 = домен рабочий).
    async fn call(
        &mut self, method: Method, path: &str, body: Option<&Value>, accept_json: bool,
    ) -> Result<reqwest::Response, FetchError> {
        match self.raw(method.clone(), path, body, accept_json).await {
            Ok(resp) => Ok(resp),
            Err(RsvError::Fail(e)) => Err(e),
            Err(RsvError::Unauthorized) => {
                let (Some(email), Some(password)) = (self.email.clone(), self.password.clone()) else {
                    return Err(error("Сессия RedShield истекла — войди заново."));
                };
                let token = login_flow(&self.base, &email, &password).await?;
                self.token = Some(token);
                match self.raw(method, path, body, accept_json).await {
                    Ok(resp) => Ok(resp),
                    Err(RsvError::Fail(e)) => Err(e),
                    Err(RsvError::Unauthorized) => {
                        Err(error("Сессия RedShield истекла — перелогин не помог. Войди заново."))
                    }
                }
            }
        }
    }

    async fn call_json(&mut self, method: Method, path: &str, body: Option<&Value>) -> Result<Value, FetchError> {
        let resp = self.call(method, path, body, true).await?;
        read_json(resp).await
    }

    /// Публичный GET без токена (challenge и т.п.).
    async fn anon_json(&self, path: &str) -> Result<Value, FetchError> {
        match self.raw(Method::GET, path, None, true).await {
            Ok(resp) => read_json(resp).await,
            Err(RsvError::Fail(e)) => Err(e),
            Err(RsvError::Unauthorized) => Err(error("RedShield отклонил запрос капчи (401) — попробуй позже.")),
        }
    }
}

/// Чтение JSON-ответа (текст → Value) с внятной подсказкой при бое.
async fn read_json(resp: reqwest::Response) -> Result<Value, FetchError> {
    let text = resp
        .text()
        .await
        .map_err(|e| error(&format!("Не удалось прочитать ответ RedShield: {e}")))?;
    serde_json::from_str(&text).map_err(|_| error("RedShield прислал ответ в формате, отличном от JSON"))
}

/// Русская подсказка под не-2xx ответ кабинета: код + сообщение из тела, если есть.
async fn upstream_error(resp: reqwest::Response) -> FetchError {
    let code = resp.status().as_u16();
    let body = resp.text().await.unwrap_or_default();
    let detail = serde_json::from_str::<Value>(&body)
        .ok()
        .and_then(|doc| {
            ["error", "message", "detail"]
                .iter()
                .find_map(|key| doc.get(*key).and_then(Value::as_str))
                .map(str::to_string)
        })
        .or_else(|| {
            let text: String = body.trim().replace('\n', " ").chars().take(140).collect();
            (!text.is_empty() && !text.starts_with('<')).then_some(text)
        });
    let hint = match code {
        400 => "RedShield отклонил запрос",
        403 => "RedShield запретил запрос (403) — сработала защита edge",
        404 => "RedShield не нашёл объект (404)",
        500..=599 => "Сервер RedShield не справился",
        _ => "RedShield вернул ошибку",
    };
    match detail {
        Some(d) => error(&format!("{hint} (HTTP {code}): {d}")),
        None => error(&format!("{hint} (HTTP {code})")),
    }
}

/// Вход в кабинет: challenge → PoW → login. 401 трактуется как неверные креды
/// (не как протухшая сессия), ретраев входа нет. Возвращает Bearer-токен.
async fn login_flow(base: &str, email: &str, password: &str) -> Result<String, FetchError> {
    let anon = Rsv::new(base, None, None, None);
    let ch = anon.anon_json("/api/v1/captcha/altcha/challenge").await?;
    let algorithm = ch.get("algorithm").and_then(Value::as_str).unwrap_or("SHA-256");
    if !algorithm.eq_ignore_ascii_case("sha-256") {
        return Err(error(&format!(
            "Неизвестный алгоритм капчи «{algorithm}» — обнови XKeen."
        )));
    }
    let challenge = ch
        .get("challenge")
        .and_then(Value::as_str)
        .ok_or_else(|| error("Капча RedShield вернула ответ без поля challenge — попробуй позже."))?;
    let salt = ch
        .get("salt")
        .and_then(Value::as_str)
        .ok_or_else(|| error("Капча RedShield вернула ответ без поля salt — попробуй позже."))?;
    let maxnumber = ch.get("maxnumber").and_then(Value::as_u64).unwrap_or(100_000);
    let signature = ch.get("signature").and_then(Value::as_str).unwrap_or("");
    // Перебор до 1_000_000 SHA-256 — CPU-работа: не на worker-потоке tokio.
    let (challenge_owned, salt_owned) = (challenge.to_string(), salt.to_string());
    let number = tokio::task::spawn_blocking(move || solve_pow(&challenge_owned, &salt_owned, maxnumber))
        .await
        .unwrap_or(None)
        .ok_or_else(|| error("Не удалось решить капчу RedShield (перебор исчерпан) — попробуй ещё раз."))?;

    let resp = match anon
        .raw(
            Method::POST,
            "/api/v1/login",
            Some(&json!({
                "email": email,
                "password": password,
                "altcha_response": altcha_response(algorithm, challenge, number, salt, signature),
                "recapcha_token": "",
            })),
            true,
        )
        .await
    {
        Ok(resp) => resp,
        Err(RsvError::Unauthorized) => {
            return Err(error("Не удалось войти — проверь email и пароль кабинета RedShield."));
        }
        Err(RsvError::Fail(e)) => return Err(e),
    };
    let doc = read_json(resp).await?;
    doc.get("token")
        .and_then(Value::as_str)
        .filter(|t| !t.trim().is_empty())
        .map(str::to_string)
        .ok_or_else(|| error("RedShield не вернул токен входа — попробуй позже."))
}

// ---------- Парсинг ответов кабинета (схемы — docs/redshield-import.md, раздел 7) ----------

/// `metadata.locations` → countries для фронтенда (RsCountryMeta: code/name/host/img).
/// Имя — русское (`name_ru`), фолбэк на `name`/код. `img` — имя файла флага как есть.
fn metadata_countries(meta: &Value) -> Vec<Value> {
    meta.get("locations")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(|loc| {
                    let code = loc.get("code").and_then(Value::as_str)?.trim().to_string();
                    if code.is_empty() {
                        return None;
                    }
                    let name = loc
                        .get("name_ru")
                        .and_then(Value::as_str)
                        .or_else(|| loc.get("name").and_then(Value::as_str))
                        .unwrap_or(&code)
                        .to_string();
                    let host = loc.get("host").and_then(Value::as_str).unwrap_or("").to_string();
                    let img = loc.get("img").and_then(Value::as_str).unwrap_or("").to_string();
                    // Готовый флаг от API (`eflag`) — код локации может быть не ISO
                    // (AMS/STM/PRA/FRA), по первым двум буквам флаг не вывести.
                    let flag = loc.get("eflag").and_then(Value::as_str).unwrap_or("").to_string();
                    Some(json!({ "code": code, "name": name, "host": host, "img": img, "flag": flag }))
                })
                .collect()
        })
        .unwrap_or_default()
}

/// `metadata.ports` → (ports, default_port): дубликаты убираем, default — флаг
/// `default:true`, при его отсутствии — первый порт.
fn metadata_ports(meta: &Value) -> (Vec<u16>, u16) {
    let mut ports: Vec<u16> = Vec::new();
    let mut default_port = 0u16;
    if let Some(list) = meta.get("ports").and_then(Value::as_array) {
        for entry in list {
            let Some(port) = entry
                .get("port")
                .and_then(Value::as_u64)
                .and_then(|n| u16::try_from(n).ok())
            else {
                continue;
            };
            if ports.contains(&port) {
                continue;
            }
            if default_port == 0 && entry.get("default").and_then(Value::as_bool).unwrap_or(false) {
                default_port = port;
            }
            ports.push(port);
        }
    }
    if default_port == 0 {
        default_port = ports.first().copied().unwrap_or(0);
    }
    (ports, default_port)
}

/// Валидность ответа `dl/2`: полный AWG-конфиг начинается с `[Interface]`;
/// запрос с `Accept: application/json` — JSON-шаблон `{"Reader":{}}` вместо конфига.
fn is_awg_conf(text: &str) -> bool {
    text.trim_start().starts_with("[Interface]")
}

/// id слота идёт в URL-путь — пропускаем только uuid-подобные значения
/// (буквы/цифры/-/_/./:), чтобы исключить инъекцию в путь.
fn sanitize_slot_id(raw: &str) -> Option<String> {
    let id = raw.trim();
    if id.is_empty() || id.len() > SLOT_ID_MAX_LEN {
        return None;
    }
    if !id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
    {
        return None;
    }
    // Dot-сегменты нормализуются Url при сборке пути — «.» и «..» в id не допускаем.
    if id == "." || id == ".." || id.starts_with('.') || id.ends_with('.') || id.contains("..") {
        return None;
    }
    Some(id.to_string())
}

fn some_if_not_empty(s: String) -> Option<String> {
    let s = s.trim().to_string();
    (!s.is_empty()).then_some(s)
}

/// GET `/awg3` — количество занятых слотов (used_keys по контракту фронтенда).
async fn count_slots(rsv: &mut Rsv) -> Result<u64, FetchError> {
    let doc = rsv.call_json(Method::GET, "/api/v1/awg3", None).await?;
    doc.as_array()
        .map(|list| list.len() as u64)
        .ok_or_else(|| error("RedShield прислал неожиданный ответ списка слотов."))
}

/// DELETE `/awg3/{id}` — освобождение слота (`{ok:true}`).
async fn delete_slot(rsv: &mut Rsv, slot_id: &str) -> Result<(), FetchError> {
    let resp = rsv
        .call(Method::DELETE, &format!("/api/v1/awg3/{slot_id}"), None, true)
        .await?;
    let text = resp.text().await.unwrap_or_default();
    if let Ok(doc) = serde_json::from_str::<Value>(&text)
        && doc.get("ok").and_then(Value::as_bool) == Some(false)
    {
        return Err(error("RedShield не освободил слот (кабинет ответил ok:false)."));
    }
    Ok(())
}

/// GET `/subscription` → paid_till; любая ошибка — None (не валим основной ответ).
async fn paid_till_of(rsv: &mut Rsv) -> Option<String> {
    match rsv.call_json(Method::GET, "/api/v1/subscription", None).await {
        Ok(doc) => doc
            .get("paid_till")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        Err(_) => None,
    }
}

// ---------- Тела запросов фронтенда (контракт frontend/src/lib/redshield.ts) ----------

#[derive(Deserialize)]
pub struct LoginReq {
    #[serde(default)]
    pub(crate) domain: Option<String>,
    #[serde(default)]
    pub(crate) email: String,
    #[serde(default)]
    pub(crate) password: String,
}

#[derive(Deserialize)]
pub struct ListReq {
    #[serde(default)]
    pub(crate) domain: Option<String>,
    #[serde(default)]
    pub(crate) email: String,
    #[serde(default)]
    pub(crate) password: String,
    #[serde(default)]
    pub(crate) token: Option<String>,
}

#[derive(Deserialize)]
pub struct ConfigReq {
    #[serde(default)]
    pub(crate) domain: Option<String>,
    #[serde(default)]
    pub(crate) email: String,
    #[serde(default)]
    pub(crate) password: String,
    #[serde(default)]
    pub(crate) token: Option<String>,
    #[serde(default)]
    pub(crate) code: String,
    #[serde(default)]
    pub(crate) port: u16,
    #[serde(default)]
    pub(crate) replace_slot_id: Option<String>,
    /// Альтернативные хосты: 0 — обычный (`*.superbhost.xyz`, часто недоступен),
    /// 1 — маскирующийся поддомен, 2 — дополнительные альтернативные хосты.
    /// По умолчанию 1 (как в кабинете: первый тумблер включён).
    #[serde(default = "default_alt_hosts_flag")]
    pub(crate) alt_hosts_flag: u8,
    /// Фильтрация DNS при выдаче конфига (кабинет: «Ограничение рекламы,
    /// трекеров и malware»). По умолчанию выключены.
    #[serde(default)]
    pub(crate) malware: bool,
    #[serde(default)]
    pub(crate) ad: bool,
    #[serde(default)]
    pub(crate) tracker: bool,
}

fn default_alt_hosts_flag() -> u8 {
    1
}

#[derive(Deserialize)]
pub struct RemoveReq {
    #[serde(default)]
    pub(crate) domain: Option<String>,
    #[serde(default)]
    pub(crate) email: String,
    #[serde(default)]
    pub(crate) password: String,
    #[serde(default)]
    pub(crate) token: Option<String>,
    #[serde(default)]
    pub(crate) slot_id: String,
}

// ---------- Маршруты ----------

/// `POST /api/redshield/login` — ALTCHA PoW + вход; ответ — плоский RsLoginResult
/// `{domain, token, paid_till}`. Бюджет: challenge + login + subscription (null-фолбэк).
pub async fn login(Json(input): Json<LoginReq>) -> Result<Json<Value>, FetchError> {
    let email = input.email.trim().to_string();
    if email.is_empty() || input.password.is_empty() {
        return Err(error("Укажи email и пароль кабинета RedShield."));
    }
    let (host, manual) = resolve_domain(input.domain.as_deref()).await?;
    let base = format!("https://{host}");
    let token = login_flow(&base, &email, &input.password).await?;
    // Успешный вход — доказательство рабочего домена: держим его в кэше.
    // Ручной домен не кэшируем: одноразово введённый не должен стать доверенным.
    if !manual {
        write_domain_cache(&host).await;
    }
    let mut rsv = Rsv::new(&host, Some(email), Some(input.password), Some(token));
    let paid_till = paid_till_of(&mut rsv).await;
    Ok(Json(json!({
        "domain": host,
        "token": rsv.token.unwrap_or_default(),
        "paid_till": paid_till,
    })))
}

/// `POST /api/redshield/list` — RsListResult: metadata (страны/порты/max_keys) +
/// used_keys из GET `/awg3` + paid_till из GET `/subscription` (3 GET, паузку
/// держит фронтенд). 401 переживается перелогом, если в теле есть креды.
pub async fn list(Json(input): Json<ListReq>) -> Result<Json<Value>, FetchError> {
    let (host, _manual) = resolve_domain(input.domain.as_deref()).await?;
    let mut rsv = Rsv::new(
        &host,
        some_if_not_empty(input.email),
        some_if_not_empty(input.password),
        input.token.as_deref().and_then(|t| some_if_not_empty(t.to_string())),
    );
    let meta = rsv.call_json(Method::GET, "/api/v1/awg3/metadata", None).await?;
    let countries = metadata_countries(&meta);
    if countries.is_empty() {
        return Err(error("RedShield не вернул ни одной страны для AWG3 — попробуй позже."));
    }
    let (ports, default_port) = metadata_ports(&meta);
    let max_keys = meta.get("max_keys").and_then(Value::as_u64).unwrap_or(0);
    let used_keys = count_slots(&mut rsv).await?;
    let paid_till = paid_till_of(&mut rsv).await;
    Ok(Json(json!({
        "domain": host,
        "paid_till": paid_till,
        "max_keys": max_keys,
        "used_keys": used_keys,
        "ports": ports,
        "default_port": default_port,
        "countries": countries,
    })))
}

/// `POST /api/redshield/config` — создать слот (`POST /awg3/`) → скачать `.conf`
/// (`POST /awg3/dl/2`). Слот остаётся занятым — освобождается только
/// config-remove. `replace_slot_id` (перевыпуск) старый слот удаляется ПОСЛЕ
/// успешного скачивания; ответ — вложенный RsConfigResult `{auth,used_keys,slot_id,port,ini}`.
pub async fn config(Json(input): Json<ConfigReq>) -> Result<Json<Value>, FetchError> {
    let code = input.code.trim().to_string();
    if code.is_empty() {
        return Err(error("Не указан код страны."));
    }
    if input.port == 0 {
        return Err(error("Некорректный порт."));
    }
    let (host, _manual) = resolve_domain(input.domain.as_deref()).await?;
    let mut rsv = Rsv::new(
        &host,
        some_if_not_empty(input.email),
        some_if_not_empty(input.password),
        input.token.as_deref().and_then(|t| some_if_not_empty(t.to_string())),
    );

    let created = rsv
        .call_json(
            Method::POST,
            "/api/v1/awg3/",
            Some(&json!({ "name": CONFIG_NAME, "location": code, "port": input.port, "alt_hosts_flag": input.alt_hosts_flag.min(2) })),
        )
        .await?;
    let slot_id = created
        .get("id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .ok_or_else(|| error("RedShield не вернул id созданного конфига — обнови список стран."))?;
    // id из ответа кабинета тоже идёт в URL-путь — только uuid-подобные значения.
    let slot_id = sanitize_slot_id(&slot_id)
        .ok_or_else(|| error("RedShield вернул некорректный id созданного конфига — обнови список стран."))?;

    // Слот уже создан: любая ошибка ниже (сеть, 401, 429, чтение тела, шаблон
    // вместо конфига) — best-effort освобождение своего id, чтобы не жечь лимит 10.
    let dl_result = async {
        let resp = rsv
            .call(
                Method::POST,
                "/api/v1/awg3/dl/2",
                Some(&json!({ "key": slot_id.clone(), "malware": input.malware, "ad": input.ad, "tracker": input.tracker })),
                false, // текст .conf; Accept: json => сервер отдаёт пустой шаблон
            )
            .await?;
        resp.text()
            .await
            .map_err(|e| error(&format!("Не удалось прочитать конфиг: {e}")))
    }
    .await;
    let ini = match dl_result {
        Ok(ini) if is_awg_conf(&ini) => ini,
        Ok(ini) => {
            // Ретраев dl/2 не было и не будет (деградация повторным запросом не лечится).
            let head: String = ini.trim().replace('\n', " ").chars().take(80).collect();
            let cleanup = match delete_slot(&mut rsv, &slot_id).await {
                Ok(()) => "Слот освобождён.",
                Err(_) => "Освободить слот не удалось — удали его вручную в кабинете RedShield.",
            };
            return Err(error(&format!(
                "RedShield вместо конфига AWG вернул неожиданный ответ: «{head}». {cleanup}"
            )));
        }
        Err(e) => {
            let _ = delete_slot(&mut rsv, &slot_id).await;
            return Err(e);
        }
    };

    // Перевыпуск: старый слот той же страны удаляем только после успеха скачивания.
    // Ошибка удаления не валит ответ (конфиг на руках), но влияет на нижнюю оценку used_keys.
    let mut min_used = 1u64;
    if let Some(old) = input.replace_slot_id.as_deref().and_then(sanitize_slot_id)
        && old != slot_id
        && delete_slot(&mut rsv, &old).await.is_err()
    {
        min_used += 1;
    }

    // Честный пересчёт слотов; при сбое пересчёта — нижняя оценка, чтобы не
    // терять уже скачанный конфиг из-за счётчика.
    let used_keys = count_slots(&mut rsv).await.unwrap_or(min_used);
    let token = rsv.token.unwrap_or_default();
    Ok(Json(json!({
        "auth": { "domain": host, "token": token },
        "used_keys": used_keys,
        "slot_id": slot_id,
        "port": input.port,
        "ini": ini,
    })))
}

/// `POST /api/redshield/config-remove` — `DELETE /awg3/{slot_id}` (слот
/// освобождается, `.conf` в профиле перестает работать) → `{used_keys}`.
pub async fn config_remove(Json(input): Json<RemoveReq>) -> Result<Json<Value>, FetchError> {
    let slot_id = sanitize_slot_id(&input.slot_id)
        .ok_or_else(|| error("Некорректный id слота — обнови список стран и повтори."))?;
    let (host, _manual) = resolve_domain(input.domain.as_deref()).await?;
    let mut rsv = Rsv::new(
        &host,
        some_if_not_empty(input.email),
        some_if_not_empty(input.password),
        input.token.as_deref().and_then(|t| some_if_not_empty(t.to_string())),
    );
    delete_slot(&mut rsv, &slot_id).await?;
    // Слот уже освобождён: ответ невалим, при сбое пересчёта отдаём 0 (самоправится при «Обновить список»).
    let used_keys = count_slots(&mut rsv).await.unwrap_or(0);
    Ok(Json(json!({ "used_keys": used_keys })))
}

// ---------- Локальный кэш списка стран (файл на устройстве) ----------
// Паттерн list_cache_get/put из amnezia_premium.rs: один файл, ключ (email)
// хранится внутри JSON и проверяется фронтендом; GET 404 — кэш пуст.

fn list_cache_path() -> PathBuf {
    PathBuf::from(crate::types::XKEEN_CONF_DIR).join("redshield-list-cache.json")
}

/// `GET /api/redshield/list-cache` — кэшированный список стран (404 — пуст).
pub async fn list_cache_get() -> Result<Json<Value>, FetchError> {
    let raw = tokio::fs::read_to_string(list_cache_path()).await.map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": "Кэш списка стран RedShield пуст" })),
            )
        } else {
            error("Кэш списка стран RedShield недоступен")
        }
    })?;
    let value: Value = serde_json::from_str(&raw).map_err(|_| error("Кэш списка стран RedShield повреждён"))?;
    Ok(Json(value))
}

/// `PUT /api/redshield/list-cache` — сохранить список стран (ListCacheEntry как есть).
pub async fn list_cache_put(Json(value): Json<Value>) -> Result<StatusCode, FetchError> {
    let path = list_cache_path();
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent).await.map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": format!("Не удалось создать каталог кэша: {e}") })),
            )
        })?;
    }
    let text = serde_json::to_string(&value).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Не удалось сериализовать кэш: {e}") })),
        )
    })?;
    tokio::fs::write(&path, text).await.map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("Не удалось сохранить кэш списка стран RedShield: {e}") })),
        )
    })?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn altcha_pow_solver() {
        // Синтетический челлендж: sha256(salt ‖ "4242") — солвер обязан найти число.
        let salt = "xkeen-test-salt";
        let digest = Sha256::digest(format!("{salt}4242").as_bytes());
        let challenge: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(solve_pow(&challenge, salt, 100_000), Some(4242));
        // Число за пределами maxnumber — решение не находится (перебор исчерпан).
        assert_eq!(solve_pow(&challenge, salt, 100), None);
        // Верхняя граница диапазона включительно.
        assert_eq!(solve_pow(&challenge, salt, 4242), Some(4242));
        // Не-hex challenge — сразу None, без перебора.
        assert_eq!(solve_pow("не-шестнадцатеричное", salt, 10), None);
        // Другая соль — не совпадёт.
        assert_eq!(solve_pow(&challenge, "other-salt", 100_000), None);
    }

    #[test]
    fn altcha_response_is_base64_compact_json() {
        let payload = altcha_payload("SHA-256", "deadbeef", 7, "salt-1", "sig-9");
        assert!(!payload.contains(' '), "пейлоад должен быть компактным");
        let b64 = altcha_response("SHA-256", "deadbeef", 7, "salt-1", "sig-9");
        let decoded = base64::engine::general_purpose::STANDARD.decode(&b64).expect("base64");
        assert_eq!(decoded.as_slice(), payload.as_bytes());
        let doc: Value = serde_json::from_slice(&decoded).expect("json");
        assert_eq!(doc["algorithm"], "SHA-256");
        assert_eq!(doc["challenge"], "deadbeef");
        assert_eq!(doc["number"], 7);
        assert_eq!(doc["salt"], "salt-1");
        assert_eq!(doc["signature"], "sig-9");
        let keys: Vec<&str> = doc.as_object().expect("object").keys().map(String::as_str).collect();
        assert_eq!(keys, ["algorithm", "challenge", "number", "salt", "signature"]);
    }

    #[test]
    fn metadata_fixture_parses() {
        // Фикстура по схеме раздела 7 docs/redshield-import.md (живой прогон 22.12.2026).
        let meta = json!({
            "locations": [
                {"code": "LT", "eflag": "🇱🇹", "host": "lt.lopata.today", "img": "lt.svg",
                 "name": "Lithuania", "name_ru": "Литва"},
                {"code": "DE", "host": "de.lopata.today", "name": "Germany"},
                {"code": "", "host": "broken"}
            ],
            "ports": [{"default": true, "port": 12968}, {"port": 13000}, {"port": 13000}],
            "max_keys": 10,
            "img_path": "https://img.example/img/flag/"
        });
        let countries = metadata_countries(&meta);
        assert_eq!(countries.len(), 2, "пустой code отсеивается");
        assert_eq!(countries[0]["code"], "LT");
        assert_eq!(countries[0]["name"], "Литва", "приоритет name_ru");
        assert_eq!(countries[0]["host"], "lt.lopata.today");
        assert_eq!(countries[0]["img"], "lt.svg");
        assert_eq!(countries[1]["name"], "Germany", "фолбэк на name");
        let (ports, default_port) = metadata_ports(&meta);
        assert_eq!(ports, vec![12968, 13000], "дубликаты портов убираются");
        assert_eq!(default_port, 12968);
        assert_eq!(meta["max_keys"].as_u64(), Some(10));

        // Пустой/битый metadata — толерантные дефолты.
        let empty = json!({});
        assert!(metadata_countries(&empty).is_empty());
        let (p, d) = metadata_ports(&empty);
        assert!(p.is_empty());
        assert_eq!(d, 0);
        // Без флага default — первый порт.
        let (p2, d2) = metadata_ports(&json!({"ports": [{"port": 13000}, {"port": 12968}]}));
        assert_eq!(p2, vec![13000, 12968]);
        assert_eq!(d2, 13000);
    }

    #[test]
    fn awg_conf_validation() {
        assert!(is_awg_conf(" [Interface]\nPrivateKey = xxx\n"));
        assert!(is_awg_conf("[Interface]\nAddress = 10.0.0.2/32"));
        // Ответ с Accept: application/json — JSON-шаблон вместо конфига.
        assert!(!is_awg_conf("{\"Reader\":{}}"));
        assert!(!is_awg_conf(""));
        assert!(!is_awg_conf("Interface"));
    }

    #[test]
    fn domain_and_slot_normalization() {
        assert_eq!(
            normalize_domain("https://My2.MYRSV.info/some/path?x=1").as_deref(),
            Some("my2.myrsv.info")
        );
        assert_eq!(normalize_domain("  myrsv.live  ").as_deref(), Some("myrsv.live"));
        assert_eq!(normalize_domain(""), None);
        assert_eq!(normalize_domain("bad domain!"), None);
        assert_eq!(
            sanitize_slot_id("3f2b1a44-0000-4000-8000-abcdefabcdef").as_deref(),
            Some("3f2b1a44-0000-4000-8000-abcdefabcdef")
        );
        assert_eq!(
            sanitize_slot_id("../../etc/passwd"),
            None,
            "инъекция в путь URL отклоняется"
        );
        assert_eq!(sanitize_slot_id(""), None);
        assert_eq!(sanitize_slot_id("."), None);
        assert_eq!(sanitize_slot_id(".."), None);
        assert_eq!(sanitize_slot_id(".abc"), None);
    }

    #[test]
    fn config_req_defaults_and_clamp() {
        // Пустой запрос: alt_hosts_flag по умолчанию 1, фильтры выкл.
        let req: ConfigReq = serde_json::from_str("{}").unwrap();
        assert_eq!(req.alt_hosts_flag, 1);
        assert!(!req.malware && !req.ad && !req.tracker);
        // Явный 0 сохраняется (обычный хост — осознанный выбор).
        let req: ConfigReq = serde_json::from_str(r#"{"alt_hosts_flag":0}"#).unwrap();
        assert_eq!(req.alt_hosts_flag, 0);
        // Заголовок обработчика не пропускает значения > 2.
        assert_eq!(
            serde_json::from_str::<ConfigReq>(r#"{"alt_hosts_flag":255}"#)
                .unwrap()
                .alt_hosts_flag
                .min(2),
            2
        );
    }

    /// Живой смоук слотов против реального кабинета — в обычный прогон НЕ входит.
    /// Гигиена скопирована из backend/examples/redshield_tls_smoke.rs: создаём
    /// ТОЛЬКО свой уникальный id, удаляем строго его, снимок списка до/после.
    /// Запуск (токен — из живого пробника, креды не светятся):
    ///   RSV_TOKEN=... [RSV_BASE=https://my2.myrsv.info] \
    ///     cargo +nightly test -- --ignored --exact live_smoke_slots
    #[tokio::test]
    #[ignore]
    async fn live_smoke_slots() {
        let token = std::env::var("RSV_TOKEN").expect("RSV_TOKEN");
        let base = std::env::var("RSV_BASE").unwrap_or_else(|_| "https://my2.myrsv.info".to_string());
        let mut rsv = Rsv::new(&base, None, None, Some(token));

        let before = slot_ids(&mut rsv).await;
        eprintln!("до: {} шт", before.len());

        // Имя с uniq, id запоминаем ЯВНО — удаляем только его.
        let name = format!("xkeen-rs-test-{}", std::process::id());
        let created = rsv
            .call_json(
                Method::POST,
                "/api/v1/awg3/",
                Some(&json!({ "name": name, "location": "LT", "port": 12968, "alt_hosts_flag": 1 })),
            )
            .await
            .expect("create");
        let my_id = created.get("id").and_then(Value::as_str).expect("id").to_string();
        eprintln!("создан свой id {my_id}");
        assert!(!before.contains(&my_id));

        let resp = rsv
            .call(
                Method::POST,
                "/api/v1/awg3/dl/2",
                Some(&json!({ "key": my_id, "malware": false, "ad": false, "tracker": false })),
                false,
            )
            .await
            .expect("dl");
        let ini = resp.text().await.expect("text");
        assert!(
            is_awg_conf(&ini),
            "dl/2 вернул не конфиг (Accept?): тело {} байт, начало {:?}",
            ini.len(),
            &ini[..ini.len().min(60)]
        );

        delete_slot(&mut rsv, &my_id).await.expect("delete own");

        let after = slot_ids(&mut rsv).await;
        eprintln!("после: {} шт", after.len());
        assert_eq!(before, after, "список слотов должен вернуться к исходному");
    }

    async fn slot_ids(rsv: &mut Rsv) -> Vec<String> {
        let doc = rsv
            .call_json(Method::GET, "/api/v1/awg3", None)
            .await
            .expect("list slots");
        doc.as_array()
            .map(|list| {
                list.iter()
                    .filter_map(|item| item.get("id").and_then(Value::as_str).map(str::to_string))
                    .collect()
            })
            .unwrap_or_default()
    }
}
