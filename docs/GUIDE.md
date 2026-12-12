# nailsign: полный гайд

Цель: человек открывает сайт в Safari, получает UDID, входит в Apple ID, и приложение подписывается и ставится прямо из Safari. Без компьютера и без pairing-файла.

> **Честная оговорка.** Адреса и параметры Apple API ниже даны по памяти и по тому, как их используют открытые проекты (SideStore, AltSign, isideload). Apple их не документирует и может менять. Перед реализацией сверяйся с исходниками этих проектов (список в конце).

---

## 1. Общая схема

```
Safari (страница nailsign)
  │ 1. .mobileconfig ──────────────► Worker /udid.mobileconfig
  │ 2. iPhone шлёт UDID ───────────► Worker /udid/callback ─► 301 обратно на сайт
  │ 3. вход в Apple ID (SRP) ──────► Worker /apple/* ─► Apple (gsa.apple.com)
  │      └ заголовки anisette ─────► публичный anisette-сервер
  │ 4. сертификат, App ID, профиль ► Worker /apple/* ─► developerservices2.apple.com
  │ 5. подпись IPA (WASM в браузере)
  │ 6. загрузка IPA ───────────────► Worker /ipa/<id> (временно)
  └ 7. itms-services://… ──────────► iOS скачивает manifest.plist и IPA по HTTPS и ставит
```

Где что живёт:

| Часть | Где | Зачем |
|---|---|---|
| Сайт | GitHub Pages | Страницы, PWA, интерфейс |
| Worker | Cloudflare Workers | Приём UDID, прокси к Apple, временная отдача IPA |
| Anisette | публичный сервер (или свой) | Заголовки «устройства» для входа в Apple |
| Сборка IPA | GitHub Actions | Собирает `nailsign.ipa` |

---

## 2. Какие API нужны

### 2.1 Профиль конфигурации (UDID), этап 1, уже сделан
- `GET /udid.mobileconfig` отдаёт профиль типа `Profile Service` с полем `DeviceAttributes` (UDID, PRODUCT, VERSION). Content-Type: `application/x-apple-aspen-config`.
- iOS присылает на `URL` из профиля `POST` с подписанным CMS-блобом, внутри которого XML plist с UDID.
- Ответ **обязан быть HTTP 301** с `Location` на сайт. Мы кладём UDID во фрагмент (`#udid=…`), чтобы он не попал в логи.

### 2.2 Anisette
Apple требует от клиента заголовки, имитирующие Mac или iPhone. Их выдаёт anisette-сервер.
- Публичные серверы SideStore и других проектов отдают JSON с заголовками: `X-Apple-I-MD`, `X-Apple-I-MD-M`, `X-Apple-I-MD-RINFO`, `X-Apple-I-MD-LU`, `X-Mme-Device-Id`, `X-Apple-I-SRL-NO`, `X-MMe-Client-Info`, `X-Apple-I-Client-Time`, `X-Apple-Locale`, `X-Apple-I-TimeZone`.
- Есть протокол v3 (проект anisette-v3-server): `/v3/client_info`, провижининг, `/v3/get_headers`.
- Свой anisette вместо публичного: надёжнее (публичный могут перегрузить или забанить), но требует хостинг, на Workers не запускается.
- Нужно проверить, отдают ли публичные серверы CORS. Если нет, запрос идёт через Worker.

### 2.3 Вход в Apple ID (GrandSlam)
- Хост: `gsa.apple.com`, сервис `/grandslam/GsService2`, список адресов в `/grandslam/GsService2/lookup`.
- Протокол: **SRP-2048**, пароль обрабатывается через PBKDF2 (параметры `s2k` / `s2k_fo`). Пароль в открытом виде не отправляется.
- Двухфакторка: подтверждение с доверенного устройства (`/auth/verify/trusteddevice`) или по SMS (`/auth/verify/phone/…`). Код вводит пользователь на странице.
- Результат: токен для приложения Xcode (`com.apple.gs.xcode.auth`) и идентификатор `adsid`, нужные для Developer Services.
- Сложно: SRP с нестандартными параметрами и plist-обмен. Лучше взять готовую реализацию, а не писать самому.

### 2.4 Developer Services (сертификаты и профили)
Хост: `developerservices2.apple.com`, сервис `QH65B2`. Заголовки: `X-Apple-GS-Token`, `X-Apple-I-Identity-Id` и anisette. Действия (имена из AltSign / SideStore, сверь с исходниками):

| Действие | Назначение |
|---|---|
| `listTeams` | Найти team ID аккаунта |
| `listDevices` / `addDevice` | Зарегистрировать UDID |
| `listAppIds` / `addAppId` | Создать App ID под bundle ID |
| `listAllDevelopmentCerts` / `submitDevelopmentCSR` | Выпустить development-сертификат по CSR |
| `revokeDevelopmentCert` | Отозвать старый (лимит сертификатов) |
| `downloadTeamProvisioningProfile` | Скачать профиль с UDID, App ID, сертификатом |
| `addApplicationGroup` и привязка | App Group, если нужны |

Ключ и CSR создаются **в браузере** (WebCrypto), закрытый ключ не покидает страницу.

### 2.5 Подпись IPA
- Нужно: распаковать IPA, заменить bundle ID и entitlements, вставить `embedded.mobileprovision`, подписать все Mach-O (приложение, расширения, фреймворки), упаковать обратно.
- Реализация: **zsign** (C++) собранный в WebAssembly, либо собственная реализация на JS. Нужна проверка, что подходящая WASM-сборка существует и работает с большими IPA в Safari.
- Ограничения iOS-Safari: память вкладки. IPA на 30–100 МБ может не поместиться, это главный технический риск этапа 3. Запасной вариант: подпись на стороне сервера (не на Workers, а на отдельном сервере с zsign).

### 2.6 Установка из Safari (OTA)
- Страница открывает ссылку `itms-services://?action=download-manifest&url=https://…/manifest.plist`.
- `manifest.plist` содержит: `software-package` (HTTPS-адрес IPA), `bundle-identifier`, `bundle-version`, `kind = software`, `title`.
- Требования: **валидный HTTPS** (самоподписанные не подходят), IPA подписан сертификатом и профилем, где есть UDID устройства.
- Хранение IPA: временное, на минуты. Варианты на Cloudflare: **KV** (лимит значения 25 МБ, может не хватить) или **R2** (нужно проверить условия бесплатного тарифа, возможно нужна карта).
- После установки: Настройки → Основные → VPN и управление устройством → довериться разработчику. Включить **Режим разработчика** (iOS 16+).

---

## 3. Что настроить, по шагам

### 3.1 Сайт (GitHub Pages)
1. Репо → Settings → Pages → Source: **GitHub Actions**.
2. Workflow `Deploy site` публикует папку `site/`. Адрес: `https://<ник>.github.io/nailsign/`.

### 3.2 Сборка IPA
1. Actions → **Build nailsign IPA** → Run workflow (или пуш в `main`).
2. Готовый `nailsign.ipa` попадает в Releases (тег `nightly`, либо `v*` при пуше тега).
3. Если упало: открой артефакт `build-log`.

### 3.3 Cloudflare Worker
1. Регистрация на cloudflare.com, раздел Workers & Pages, выбери имя поддомена `workers.dev`. Домен покупать не нужно.
2. My Profile → API Tokens → Create Token → шаблон «Edit Cloudflare Workers». Скопируй токен и Account ID.
3. Репо → Settings → Secrets and variables → Actions → добавь `CLOUDFLARE_API_TOKEN` и `CLOUDFLARE_ACCOUNT_ID`.
4. Actions → **Deploy worker** → Run workflow.
5. Проверка: открой `https://nailsign-api.<имя>.workers.dev/health`, должен ответить `ok`.
6. Впиши адрес в `site/config.js`:
   ```js
   window.NAILSIGN_API = "https://nailsign-api.<имя>.workers.dev";
   ```

### 3.4 Проверка этапа 1 на телефоне
1. Открой `…/install.html` в Safari на iPhone.
2. «Получить UDID» → разреши загрузку профиля → Настройки → «Профиль загружен» → Установить.
3. Должен открыться сайт с надписью «UDID получен».
4. Профиль можно удалить: Настройки → Основные → VPN и управление устройством.

---

## 4. План разработки

| Этап | Что | Статус |
|---|---|---|
| 0 | Сборка IPA в Actions, релиз, сайт | готово |
| 1 | UDID через профиль + Worker | готово, ждёт проверки на устройстве |
| 2 | Вход в Apple ID: anisette, SRP, 2FA | не начат |
| 3 | Сертификат, App ID, профиль, подпись в браузере | не начат |
| 4 | Временное хранилище, manifest, установка | не начат |
| 5 | LiveContainer и самоспаривание iOS 27+ | не начат |

Для этапа 2 сначала изучить готовые реализации и выбрать, что портировать (см. ссылки).

---

## 5. Безопасность и ответственность

- **Пароль Apple ID.** Через Worker он не должен проходить в открытом виде: SRP делается в браузере. Всё равно: ничего не хранить, ничего не писать в логи, в README честно описать, что происходит, и советовать отдельный Apple ID.
- **pairing-файл не принимается и не нужен.** Он даёт управление телефоном, на сервер его загружать нельзя.
- **Ограничения бесплатного аккаунта.** Подпись 7 дней, 3 приложения, 10 App ID за 7 дней. Автообновление в такой схеме невозможно, пока пользователь не зайдёт на сайт снова.
- **Условия Apple.** Использование приватных API Apple может нарушать условия. Риск: блокировка Apple ID пользователя. Предупреждать об этом.
- **Нагрузка и анти-спам.** Лимиты на Worker, защита от злоупотребления прокси (иначе он станет открытым прокси к Apple).
- **Юридическое.** Не называть проект «связанным с Apple». Не распространять чужие приложения без прав.

---

## 6. Частые проблемы

| Проблема | Причина и решение |
|---|---|
| Кнопка скачивания серая | Нет релиза: проверь успешность `Build nailsign IPA` |
| 404 на скачивании | То же самое |
| Профиль не открывается | Safari блокирует загрузку: разреши в запросе браузера |
| После профиля возврат на пустую страницу | Ответ Worker не 301 или неверный `SITE_URL` |
| «Не удалось прочитать UDID» | iOS прислал не plist: проверь, что профиль именно `Profile Service` |
| Приложение не открывается | Не включён Режим разработчика или нет доверия разработчику |
| Установка из Safari молча не идёт | HTTPS недействителен, или UDID нет в профиле |

---

## 7. Источники, по которым сверять реализацию

- SideStore: https://github.com/SideStore/SideStore
- apple-private-apis (вход в Apple, anisette, на Rust): https://github.com/SideStore/apple-private-apis
- AltSign (работа с сертификатами и профилями): https://github.com/SideStore/AltSign
- isideload: https://github.com/nab138/isideload
- anisette-v3-server: https://github.com/Dadoum/anisette-v3-server
- zsign (подпись IPA): https://github.com/zhlynn/zsign
- LiveContainer: https://github.com/LiveContainer/LiveContainer
- Документация SideStore: https://docs.sidestore.io
- SideInstaller (пример самоспаривания на iOS 27+): https://github.com/FrizzleM/SideInstaller

Часть этих ссылок я не открывал в этой сессии. Прежде чем опираться на конкретный репозиторий, проверь, что он существует и поддерживается.
