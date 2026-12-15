//! nailsign-wasm: вход в Apple ID, регистрация UDID, подпись IPA и упаковка обратно в IPA.
//! Всё выполняется в браузере. Сетевые запросы к Apple идут через прокси (worker, путь /p/).
//!
//! ВАЖНО: этот код ещё ни разу не собирался. Правится по ошибкам CI (.github/workflows/wasm.yml).

use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};

use isideload::{
    anisette::remote_v3::RemoteV3AnisetteProvider,
    auth::apple_account::{AppleAccount, TwoFactorCallbackParams, TwoFactorCallbackResponse},
    dev::{
        app_ids::AppIdsApi,
        certificates::CertificatesApi,
        developer_session::DeveloperSession,
        device_type::DeveloperDeviceType,
        devices::DevicesApi,
        teams::TeamsApi,
    },
    sideload::{
        SideloaderBuilder, TeamSelection,
        builder::{ExtensionsBehavior, ExtensionsBehaviorSelection, MaxCertsBehavior},
        bundle::Bundle,
    },
    util::{
        callbacks::{ExtensionsBehaviorCallbackBox, MaxCertsCallbackBox},
        storage::{InMemoryStorage, SideloadingStorage},
    },
};
use rootcause::prelude::*;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;

/// js_sys::Function не Send/Sync, а isideload этого требует. В браузере поток один, так что это безопасно.
struct SendSync<T>(T);
unsafe impl<T> Send for SendSync<T> {}
unsafe impl<T> Sync for SendSync<T> {}

#[wasm_bindgen(start)]
pub fn start() {
    console_error_panic_hook::set_once();
}

fn js_err(e: Report) -> JsError {
    JsError::new(&format!("{e:?}"))
}

/// Разбор ответа JS-колбэка 2FA (строка JSON):
///   {"submit":"123456"} | {"sms":<id>} | "devices" | "resend" | "abort"
fn parse_2fa_response(v: JsValue) -> Result<TwoFactorCallbackResponse, Report> {
    let s = v
        .as_string()
        .ok_or_else(|| report!("2FA callback must return a JSON string"))?;
    let j: serde_json::Value =
        serde_json::from_str(&s).map_err(|e| report!("bad 2FA json: {e}"))?;
    if let Some(code) = j.get("submit").and_then(|x| x.as_str()) {
        return Ok(TwoFactorCallbackResponse::SubmitCode(code.to_string()));
    }
    if let Some(id) = j.get("sms").and_then(|x| x.as_u64()) {
        return Ok(TwoFactorCallbackResponse::SendSms(id as u32));
    }
    Ok(match j.as_str() {
        Some("devices") => TwoFactorCallbackResponse::SendToDevices,
        Some("resend") => TwoFactorCallbackResponse::ResendCode,
        _ => TwoFactorCallbackResponse::Abort,
    })
}

/// Результат подписи: байты IPA и данные для manifest.plist.
#[wasm_bindgen]
pub struct SignResult {
    ipa: Vec<u8>,
    bundle_id: String,
    name: String,
    version: String,
}

#[wasm_bindgen]
impl SignResult {
    /// Забрать байты IPA (без копии; второй вызов вернёт пустой массив).
    pub fn take_ipa(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.ipa)
    }
    #[wasm_bindgen(getter)]
    pub fn bundle_id(&self) -> String {
        self.bundle_id.clone()
    }
    #[wasm_bindgen(getter)]
    pub fn name(&self) -> String {
        self.name.clone()
    }
    #[wasm_bindgen(getter)]
    pub fn version(&self) -> String {
        self.version.clone()
    }
}

/// Подписать IPA и вернуть байты подписанного IPA вместе с данными приложения.
///
/// - `ipa`: байты исходного IPA
/// - `udid`: UDID устройства (из шага 1)
/// - `proxy_url`: например "https://nailsign.davidik.workers.dev/p/" (к нему добавится закодированный URL Apple)
/// - `anisette_url`: адрес anisette v3 сервера
/// - `revoke_certs`: true, если при лимите сертификатов можно отозвать старые
///   (сломает другие приложения, подписанные этим аккаунтом)
/// - `on_two_factor`: JS-функция (paramsJson: string) => Promise<string>, формат ответа см. parse_2fa_response
#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub async fn sign_ipa(
    email: String,
    password: String,
    ipa: Vec<u8>,
    udid: String,
    device_name: String,
    proxy_url: String,
    anisette_url: String,
    revoke_certs: bool,
    fast: bool,
    key_pkcs8: Vec<u8>,
    strip_ext: bool,
    on_progress: js_sys::Function,
    on_two_factor: js_sys::Function,
) -> Result<SignResult, JsError> {
    sign_ipa_inner(
        email,
        password,
        ipa,
        udid,
        device_name,
        proxy_url,
        anisette_url,
        revoke_certs,
        fast,
        key_pkcs8,
        strip_ext,
        on_progress,
        on_two_factor,
    )
    .await
    .map_err(js_err)
}

#[allow(clippy::too_many_arguments)]
async fn sign_ipa_inner(
    email: String,
    password: String,
    ipa: Vec<u8>,
    udid: String,
    device_name: String,
    proxy_url: String,
    anisette_url: String,
    revoke_certs: bool,
    fast: bool,
    key_pkcs8: Vec<u8>,
    strip_ext: bool,
    on_progress: js_sys::Function,
    on_two_factor: js_sys::Function,
) -> Result<SignResult, Report> {
    // Сообщения о ходе работы уходят в JS (там добавляется время)
    let progress = |s: &str| {
        let _ = on_progress.call1(&JsValue::NULL, &JsValue::from_str(s));
    };

    // 0) В браузере у isideload-vfs нет файловой системы по умолчанию: подключаем чистую, в памяти
    isideload_vfs::set_vfs(Box::new(isideload_vfs::memory::MemoryVfs::new()));

    // 1) Вход в Apple ID
    let cb = SendSync(on_two_factor);
    let two_factor = move |params: TwoFactorCallbackParams| {
        let f = SendSync(cb.0.clone());
        async move {
            let json = serde_json::to_string(&params).map_err(|e| report!("2FA params: {e}"))?;
            let ret = f
                .0
                .call1(&JsValue::NULL, &JsValue::from_str(&json))
                .map_err(|e| report!("2FA callback failed: {e:?}"))?;
            let resolved = JsFuture::from(js_sys::Promise::resolve(&ret))
                .await
                .map_err(|e| report!("2FA callback rejected: {e:?}"))?;
            parse_2fa_response(resolved)
        }
    };

    let provider = RemoteV3AnisetteProvider::new(
        &anisette_url,
        Box::new(InMemoryStorage::new()),
        "0".to_string(),
    )?
    // В браузере и HTTP, и WebSocket anisette идут через наш прокси
    .set_websocket_proxy(Some(proxy_url.clone()))?;

    let mut account = AppleAccount::builder(&email)
        .anisette_provider(provider)
        .proxy_url(Some(proxy_url))
        .login(&password, two_factor)
        .await?;

    progress("Вход в Apple ID выполнен");
    let dev_session = DeveloperSession::from_account(&mut account).await?;
    progress("Сессия разработчика открыта");

    // 2) Sideloader: сертификат, App ID, профиль
    let max_certs = if revoke_certs {
        MaxCertsBehavior::<MaxCertsCallbackBox>::Revoke
    } else {
        MaxCertsBehavior::<MaxCertsCallbackBox>::Error
    };

    // RSA-ключ генерирует браузер (WebCrypto, миллисекунды). Генерация в самом wasm
    // на телефоне идёт десятки минут. isideload берёт готовый ключ из хранилища.
    let storage = InMemoryStorage::new();
    if !key_pkcs8.is_empty() {
        use sha2::{Digest, Sha256};
        let h = hex::encode(Sha256::digest(email.as_bytes()));
        storage.store_data(&format!("{}/key", h), &key_pkcs8)?;
        progress("Ключ получен из браузера");
    } else {
        progress("Ключ генерируется внутри wasm (может быть очень долго)");
    }

    let mut sideloader =
        SideloaderBuilder::<MaxCertsCallbackBox, ExtensionsBehaviorCallbackBox>::new(
            dev_session,
            email.clone(),
        )
        .team_selection(TeamSelection::First)
        .max_certs_behavior(max_certs)
        .storage(Box::new(storage))
        .machine_name("nailsign".to_string())
        .extensions_behavior(ExtensionsBehaviorSelection::Fixed(
            ExtensionsBehavior::ReuseMain,
        ))
        .build();

    let team = sideloader.get_team().await?;
    progress("Команда разработчика получена");

    // 3) Регистрируем UDID в аккаунте (при установке по USB это делает isideload, при подписи без установки нет)
    sideloader
        .get_dev_session()
        .ensure_device_registered(&team, &device_name, &udid, None)
        .await?;
    progress("Устройство зарегистрировано");

    // 4) Подпись в виртуальной файловой системе.
    // Распаковку делаем сами: штатная в isideload использует настоящую ФС, а в браузере её нет.
    progress("Файловая система готова");
    let app_dir = extract_ipa(&ipa, strip_ext)?;
    drop(ipa);
    progress("IPA распакован (дальше сертификат, App ID, профиль и сама подпись)");

    // Прогресс самой подписи. Каждый вызов отдаёт управление браузеру (JS возвращает Promise
    // с setTimeout), иначе страница не перерисовывается и выглядит зависшей.
    let op = &on_progress;
    let last = std::cell::Cell::new(-100i32);
    let sign_progress = |p: f32| {
        let pct = (p * 100.0) as i32;
        let emit = pct - last.get() >= 5 || pct >= 100;
        if emit {
            last.set(pct);
        }
        async move {
            if emit {
                let msg = format!("Подпись {}%", pct);
                if let Ok(ret) = op.call1(&JsValue::NULL, &JsValue::from_str(&msg)) {
                    let _ = JsFuture::from(js_sys::Promise::resolve(&ret)).await;
                }
            }
        }
    };

    let (signed_app, _special) = sideloader
        .sign_app(
            app_dir,
            Some(team),
            false,
            Some(sign_progress),
            None,
            None,
        )
        .await?;

    progress("Подпись выполнена");

    // 5) Данные подписанного приложения для manifest.plist
    let bundle = Bundle::new(signed_app.clone())?;
    let bundle_id = bundle
        .bundle_identifier()
        .ok_or_else(|| report!("signed app has no bundle identifier"))?
        .to_string();
    let name = bundle.bundle_name().unwrap_or(&bundle_id).to_string();
    let version = read_version(&signed_app).unwrap_or_else(|| "1.0".to_string());

    // 6) Упаковка подписанного .app обратно в IPA
    let packed = pack_ipa(&signed_app, fast)?;
    progress("IPA упакован");

    // 7) Освобождаем память: выбрасываем виртуальную файловую систему со всеми файлами
    isideload_vfs::set_vfs(Box::new(isideload_vfs::memory::MemoryVfs::new()));

    Ok(SignResult {
        ipa: packed,
        bundle_id,
        name,
        version,
    })
}

fn read_version(app_dir: &Path) -> Option<String> {
    let bytes = isideload_vfs::fs::read(app_dir.join("Info.plist")).ok()?;
    let v = plist::Value::from_reader(Cursor::new(bytes)).ok()?;
    let d = v.as_dictionary()?;
    d.get("CFBundleShortVersionString")
        .or_else(|| d.get("CFBundleVersion"))
        .and_then(|x| x.as_string())
        .map(|s| s.to_string())
}

/// Распаковать IPA в виртуальную ФС и вернуть путь к единственной папке Payload/*.app
fn extract_ipa(ipa: &[u8], strip_ext: bool) -> Result<PathBuf, Report> {
    use std::io::Read;

    let root = PathBuf::from("/work");
    isideload_vfs::fs::create_dir_all(&root)?;

    let mut archive = zip::ZipArchive::new(Cursor::new(ipa))
        .map_err(|e| report!("Не удалось открыть IPA как zip: {e}"))?;
    let mut links: Vec<(PathBuf, String)> = Vec::new();

    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .map_err(|e| report!("Ошибка чтения записи {i} в IPA: {e}"))?;
        // enclosed_name отбрасывает опасные пути вида ../
        let Some(rel) = entry.enclosed_name() else { continue };
        // Расширения (виджеты, Watch) на бесплатном аккаунте требуют отдельные App ID и профили
        // и часто ломают установку, а само приложение работает и без них.
        if strip_ext
            && rel.components().any(|c| {
                matches!(c.as_os_str().to_str(), Some("PlugIns") | Some("Watch") | Some("AppClip"))
            })
        {
            continue;
        }
        let out = root.join(rel);

        if entry.is_dir() {
            isideload_vfs::fs::create_dir_all(&out)?;
            continue;
        }
        if let Some(parent) = out.parent() {
            isideload_vfs::fs::create_dir_all(parent)?;
        }
        let mut data = Vec::with_capacity(entry.size() as usize);
        entry.read_to_end(&mut data)?;

        // символические ссылки отложим: в памяти ссылка возможна только на уже существующий файл
        if entry.unix_mode().is_some_and(|m| m & 0o170000 == 0o120000) {
            links.push((out, String::from_utf8_lossy(&data).to_string()));
            continue;
        }
        isideload_vfs::fs::write(&out, &data)?;
    }

    // ссылки на файлы заменяем копиями; ссылки на папки пропускаем (в iOS-приложениях их почти не бывает)
    for (link, target) in links {
        let resolved = link.parent().unwrap_or(&root).join(&target);
        if let Ok(data) = isideload_vfs::fs::read(&resolved) {
            isideload_vfs::fs::write(&link, &data)?;
        }
    }

    let payload = root.join("Payload");
    let mut apps = Vec::new();
    for entry in isideload_vfs::fs::read_dir(&payload)
        .map_err(|e| report!("В IPA нет папки Payload: {e}"))?
    {
        let entry = entry?;
        let path = entry.path();
        if entry.file_type()?.is_dir() && path.extension().is_some_and(|e| e == "app") {
            apps.push(path);
        }
    }
    match apps.len() {
        1 => Ok(apps.remove(0)),
        0 => Err(report!("В Payload нет папки .app")),
        _ => Err(report!("В Payload несколько папок .app, поддерживается одна")),
    }
}

fn pack_ipa(app_dir: &Path, fast: bool) -> Result<Vec<u8>, Report> {
    let parent = app_dir
        .parent()
        .ok_or_else(|| report!("signed app has no parent dir"))?
        .to_path_buf();
    let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let opts = zip::write::SimpleFileOptions::default()
        // быстрый режим: без пересжатия (быстрее упаковка, но файл для загрузки больше);
        // обычный режим: сжатие, как раньше
        .compression_method(if fast { zip::CompressionMethod::Stored } else { zip::CompressionMethod::Deflated })
        .unix_permissions(0o755);
    zip.add_directory("Payload/", opts)?;
    add_dir(&mut zip, &parent, app_dir, opts)?;
    Ok(zip.finish()?.into_inner())
}

fn add_dir(
    zip: &mut zip::ZipWriter<Cursor<Vec<u8>>>,
    root: &Path,
    dir: &Path,
    opts: zip::write::SimpleFileOptions,
) -> Result<(), Report> {
    let rel = dir.strip_prefix(root)?.to_string_lossy().replace('\\', "/");
    zip.add_directory(format!("Payload/{rel}/"), opts)?;
    for entry in isideload_vfs::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if entry.file_type()?.is_dir() {
            add_dir(zip, root, &path, opts)?;
        } else {
            let rel = path.strip_prefix(root)?.to_string_lossy().replace('\\', "/");
            zip.start_file(format!("Payload/{rel}"), opts)?;
            zip.write_all(&isideload_vfs::fs::read(&path)?)?;
        }
    }
    Ok(())
}


/// Замер скорости частей подписи без входа в Apple: распаковка, чтение, хеши, RSA, упаковка.
/// Каждая строка отчёта уходит в on_progress (JS-функция, может вернуть Promise для перерисовки).
#[wasm_bindgen]
pub async fn bench(
    ipa: Vec<u8>,
    key_pkcs8: Vec<u8>,
    on_progress: js_sys::Function,
) -> Result<(), JsError> {
    bench_inner(ipa, key_pkcs8, on_progress).await.map_err(js_err)
}

async fn bench_inner(
    ipa: Vec<u8>,
    key_pkcs8: Vec<u8>,
    on_progress: js_sys::Function,
) -> Result<(), Report> {
    use rsa::pkcs1v15::SigningKey;
    use rsa::pkcs8::DecodePrivateKey;
    use rsa::signature::{SignatureEncoding, Signer};
    use sha2::{Digest, Sha256};
    use web_time::Instant;

    async fn say(f: &js_sys::Function, msg: String) {
        if let Ok(ret) = f.call1(&JsValue::NULL, &JsValue::from_str(&msg)) {
            let _ = JsFuture::from(js_sys::Promise::resolve(&ret)).await;
        }
    }

    isideload_vfs::set_vfs(Box::new(isideload_vfs::memory::MemoryVfs::new()));

    let t = Instant::now();
    let app_dir = extract_ipa(&ipa, false)?;
    say(&on_progress, format!("Распаковка IPA в память: {} мс", t.elapsed().as_millis())).await;

    // Главный бинарник: имя берём из Info.plist (CFBundleExecutable)
    let info = isideload_vfs::fs::read(app_dir.join("Info.plist"))?;
    let exe = plist::Value::from_reader(Cursor::new(info))
        .ok()
        .and_then(|v| v.into_dictionary())
        .and_then(|d| d.get("CFBundleExecutable").and_then(|x| x.as_string().map(|s| s.to_string())))
        .ok_or_else(|| report!("no CFBundleExecutable"))?;

    let t = Instant::now();
    let bin = isideload_vfs::fs::read(app_dir.join(&exe))?;
    say(&on_progress, format!("Чтение главного бинарника ({:.1} МБ): {} мс", bin.len() as f64 / 1048576.0, t.elapsed().as_millis())).await;

    let t = Instant::now();
    let h256 = Sha256::digest(&bin);
    say(&on_progress, format!("SHA-256 бинарника: {} мс ({:02x})", t.elapsed().as_millis(), h256[0])).await;

    let t = Instant::now();
    let mut n = 0u32;
    for page in bin.chunks(4096) {
        let _ = Sha256::digest(page);
        n += 1;
    }
    say(&on_progress, format!("SHA-256 постранично ({} страниц): {} мс", n, t.elapsed().as_millis())).await;

    let t = Instant::now();
    let _ = sha1::Sha1::digest(&bin);
    say(&on_progress, format!("SHA-1 бинарника: {} мс", t.elapsed().as_millis())).await;

    let t = Instant::now();
    let key = rsa::RsaPrivateKey::from_pkcs8_der(&key_pkcs8)?;
    say(&on_progress, format!("Разбор RSA-ключа: {} мс", t.elapsed().as_millis())).await;

    let sk = SigningKey::<Sha256>::new(key);
    for i in 1..=3 {
        let t = Instant::now();
        let sig = sk.sign(b"nailsign bench");
        say(&on_progress, format!("RSA-подпись #{}: {} мс ({} байт)", i, t.elapsed().as_millis(), sig.to_bytes().len())).await;
    }

    let t = Instant::now();
    let packed = pack_ipa(&app_dir, true)?;
    say(&on_progress, format!("Упаковка без сжатия ({:.1} МБ): {} мс", packed.len() as f64 / 1048576.0, t.elapsed().as_millis())).await;

    isideload_vfs::set_vfs(Box::new(isideload_vfs::memory::MemoryVfs::new()));
    say(&on_progress, "Замер завершён".to_string()).await;
    Ok(())
}


/// Управление аккаунтом: вход один раз, дальше команды из JS по очереди.
/// on_command(prev) -> Promise<string JSON>: {"op":"list"} | {"op":"revoke","serial":"…"} |
/// {"op":"delete","id":"…"} | {"op":"close"}. prev: ответ на прошлую команду (JSON-строка, в первый раз "").
#[wasm_bindgen]
pub async fn manage(
    email: String,
    password: String,
    proxy_url: String,
    anisette_url: String,
    on_progress: js_sys::Function,
    on_two_factor: js_sys::Function,
    on_command: js_sys::Function,
) -> Result<(), JsError> {
    manage_inner(email, password, proxy_url, anisette_url, on_progress, on_two_factor, on_command)
        .await
        .map_err(js_err)
}

async fn manage_inner(
    email: String,
    password: String,
    proxy_url: String,
    anisette_url: String,
    on_progress: js_sys::Function,
    on_two_factor: js_sys::Function,
    on_command: js_sys::Function,
) -> Result<(), Report> {
    let progress = |s: &str| {
        let _ = on_progress.call1(&JsValue::NULL, &JsValue::from_str(s));
    };
    isideload_vfs::set_vfs(Box::new(isideload_vfs::memory::MemoryVfs::new()));

    let cb = SendSync(on_two_factor);
    let two_factor = move |params: TwoFactorCallbackParams| {
        let f = SendSync(cb.0.clone());
        async move {
            let json = serde_json::to_string(&params).map_err(|e| report!("2FA params: {e}"))?;
            let ret = f
                .0
                .call1(&JsValue::NULL, &JsValue::from_str(&json))
                .map_err(|e| report!("2FA callback failed: {e:?}"))?;
            let resolved = JsFuture::from(js_sys::Promise::resolve(&ret))
                .await
                .map_err(|e| report!("2FA callback rejected: {e:?}"))?;
            parse_2fa_response(resolved)
        }
    };
    let provider = RemoteV3AnisetteProvider::new(
        &anisette_url,
        Box::new(InMemoryStorage::new()),
        "0".to_string(),
    )?
    .set_websocket_proxy(Some(proxy_url.clone()))?;
    let mut account = AppleAccount::builder(&email)
        .anisette_provider(provider)
        .proxy_url(Some(proxy_url))
        .login(&password, two_factor)
        .await?;
    progress("Вход в Apple ID выполнен");
    let mut dev = DeveloperSession::from_account(&mut account).await?;
    let team = dev
        .list_teams()
        .await?
        .into_iter()
        .next()
        .ok_or_else(|| report!("В аккаунте нет команды разработчика"))?;
    progress("Команда разработчика получена");

    let mut prev = String::new();
    loop {
        let ret = on_command
            .call1(&JsValue::NULL, &JsValue::from_str(&prev))
            .map_err(|e| report!("command callback failed: {e:?}"))?;
        let cmd = JsFuture::from(js_sys::Promise::resolve(&ret))
            .await
            .map_err(|e| report!("command callback rejected: {e:?}"))?
            .as_string()
            .unwrap_or_default();
        let j: serde_json::Value = serde_json::from_str(&cmd).unwrap_or(serde_json::Value::Null);
        let op = j.get("op").and_then(|x| x.as_str()).unwrap_or("close");

        let result: Result<serde_json::Value, Report> = async {
            match op {
                "list" => {
                    let certs = dev.list_all_development_certs(&team, DeveloperDeviceType::Ios).await?;
                    let apps = dev.list_app_ids(&team, DeveloperDeviceType::Ios).await?;
                    let devices = dev.list_devices(&team, DeveloperDeviceType::Ios).await?;
                    Ok(serde_json::json!({
                        "op": "list",
                        "team": { "id": team.team_id, "name": team.name },
                        "certs": certs.iter().map(|c| serde_json::json!({
                            "serial": c.serial_number,
                            "name": c.name,
                            "machine": c.machine_name,
                            "status": c.status,
                            "expires": c.expiration_date.as_ref().map(|d| d.to_xml_format()),
                        })).collect::<Vec<_>>(),
                        "appIds": apps.app_ids.iter().map(|a| serde_json::json!({
                            "id": a.app_id_id,
                            "identifier": a.identifier,
                            "name": a.name,
                            "expires": a.expiration_date.as_ref().map(|d| d.to_xml_format()),
                        })).collect::<Vec<_>>(),
                        "appIdsLeft": apps.available_quantity,
                        "appIdsMax": apps.max_quantity,
                        "devices": devices.iter().map(|d| serde_json::json!({
                            "name": d.name, "udid": d.device_number, "status": d.status,
                        })).collect::<Vec<_>>(),
                    }))
                }
                "revoke" => {
                    let serial = j.get("serial").and_then(|x| x.as_str()).unwrap_or_default();
                    dev.revoke_development_cert(&team, serial, DeveloperDeviceType::Ios).await?;
                    Ok(serde_json::json!({ "op": "revoke", "ok": true }))
                }
                "delete" => {
                    let id = j.get("id").and_then(|x| x.as_str()).unwrap_or_default();
                    dev.delete_app_id(&team, id, DeveloperDeviceType::Ios).await?;
                    Ok(serde_json::json!({ "op": "delete", "ok": true }))
                }
                _ => Ok(serde_json::Value::Null),
            }
        }
        .await;

        if op == "close" {
            break;
        }
        prev = match result {
            Ok(v) => v.to_string(),
            Err(e) => serde_json::json!({ "op": op, "error": format!("{e:?}") }).to_string(),
        };
    }
    isideload_vfs::set_vfs(Box::new(isideload_vfs::memory::MemoryVfs::new()));
    Ok(())
}
