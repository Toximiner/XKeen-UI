//! Smoke-тест живого API (не часть бандла): полный цикл слота `create → dl/2 →
//! delete` из нашего TLS-стека (reqwest+rustls) и критерий валидности конфига.
//! ВАЖНО (проверено 22.12.2026): `POST /awg3/dl/2` с заголовком
//! `Accept: application/json` отвечает 200 `{"Reader":{}}` (контент-негосиация:
//! сервер отдаёт JSON-шаблон вместо рендеренного `.conf`) — НЕ TLS-фингерпринт.
//! Без Accept (или с `text/*`) rustls получает полный конфиг. Критерий: полный
//! `.conf` начинается с `[Interface]`.
//!
//! Запуск (токен — из пробника, креды не светятся):
//!   RSV_TOKEN=... cargo +nightly run --release --example redshield_tls_smoke
//!
//! Гигиена слотов: создаём ТОЛЬКО свой конфиг с уникальным именем, id держим
//! в переменной, удаляем строго его; до и после — снимок списка для сверки.

use serde_json::{Value, json};

const UA: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 \
    (KHTML, like Gecko) Chrome/131.0 Safari/537.36";

fn base() -> String {
    std::env::var("RSV_BASE").unwrap_or_else(|_| "https://my2.myrsv.info".to_string())
}

fn client() -> reqwest::blocking::Client {
    reqwest::blocking::Client::builder()
        .user_agent(UA)
        .timeout(std::time::Duration::from_secs(25))
        .build()
        .expect("client")
}

fn main() {
    let token = std::env::var("RSV_TOKEN").expect("RSV_TOKEN");
    let c = client();

    let list = |c: &reqwest::blocking::Client| -> Vec<String> {
        c.get(format!("{}/api/v1/awg3", base()))
            .bearer_auth(&token)
            .send()
            .and_then(reqwest::blocking::Response::json::<Vec<Value>>)
            .map(|v| v.iter().filter_map(|i| i["id"].as_str().map(String::from)).collect())
            .unwrap_or_default()
    };

    let before = list(&c);
    println!("до: {} шт", before.len());

    // имя с uniq, id запоминаем ЯВНО — удаляем только его
    let name = format!("xkeen-tls-smoke-{}", std::process::id());
    let created: Value = c
        .post(format!("{}/api/v1/awg3/", base()))
        .bearer_auth(&token)
        .json(&json!({"name": name, "location": "LT", "port": 12968, "alt_hosts_flag": 1}))
        .send()
        .and_then(|r| r.json())
        .expect("create");
    let my_id = created["id"].as_str().expect("id").to_string();
    println!("создан свой id {my_id}");
    assert!(!before.contains(&my_id));

    let dl = c
        .post(format!("{}/api/v1/awg3/dl/2", base()))
        .bearer_auth(&token)
        .json(&json!({"key": my_id, "malware": false, "ad": false, "tracker": false}))
        .send()
        .and_then(|r| r.text())
        .expect("dl");
    let full = dl.trim_start().starts_with("[Interface]");
    println!(
        "ВЕРДИКТ: {} (тело {} байт, начало: {:?})",
        if full {
            "rustls ПРОХОДИТ гейт"
        } else {
            "rustls ДЕГРАДИРОВАН"
        },
        dl.len(),
        &dl[..dl.len().min(60)]
    );

    let del: Value = c
        .delete(format!("{}/api/v1/awg3/{my_id}", base()))
        .bearer_auth(&token)
        .send()
        .and_then(|r| r.json())
        .expect("delete");
    println!("удаление своего: {del}");

    let after = list(&c);
    println!("после: {} шт, совпадает с «до»: {}", after.len(), after == before);
    if after != before {
        eprintln!("!!! список изменился: до {before:?}, после {after:?}");
        std::process::exit(1);
    }
}
